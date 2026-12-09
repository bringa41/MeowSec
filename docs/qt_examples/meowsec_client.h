// MeowSec - the recommended QProcess client for the backend.
//
// This header is the integration contract in code: it launches meowsec.exe,
// keeps stdout and stderr apart, parses the JSON defensively and classifies
// every outcome of the process. The example programs in this folder use it.
//
// The backend never writes a log line to stdout: stdout carries exactly one
// JSON document. stderr carries the progress lines and the error messages.
// The two streams must therefore never be joined.
//
// **The exit code alone does not tell whether every file of a scan was
// read completely.** A file that exists but could only be read partially is
// counted in "summary.files_partial" and carries the status "partial" in
// its own entry; the scan itself was complete and the exit code stays 0.
// Use scanCounts() below and look at the status of every entry.
//
// The class is deliberately **not** a QObject: it has no signal and no
// slot, so no moc run is needed and the header can be dropped into any
// project as it is.
//
// SPDX-License-Identifier: MIT
#pragma once

#include <QByteArray>
#include <QDir>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QString>
#include <QStringList>
#include <QJsonValue>
#include <QProcess>

#include <utility>

namespace meowsec {

// The outcome of one run of the backend. It combines the exit code of the
// process with the situations in which the process itself failed.
enum class Outcome {
    Ok,                 // exit code 0
    UsageError,        // exit code 2: the arguments were wrong
    TargetError,       // exit code 3: the target does not exist or could not be read
    PartialSuccess,    // exit code 4: the work is incomplete, the report is usable
    OutputError,       // exit code 5: the report or the database could not be written
    VerificationFailed,// exit code 6: the verification found a discrepancy
    InternalError,     // exit code 1: an unexpected error inside the backend
    LaunchFailed,      // the process could not be started at all
    DeploymentFailure, // an exit code outside 0..6: the installation is incomplete
    Timeout,           // the process was terminated by the client
    InvalidOutput      // the process produced no valid JSON document
};

[[nodiscard]] inline QString outcomeName(Outcome outcome) {
    switch (outcome) {
    case Outcome::Ok: return QStringLiteral("ok");
    case Outcome::UsageError: return QStringLiteral("usage-error");
    case Outcome::TargetError: return QStringLiteral("target-error");
    case Outcome::PartialSuccess: return QStringLiteral("partial-success");
    case Outcome::OutputError: return QStringLiteral("output-error");
    case Outcome::VerificationFailed: return QStringLiteral("verification-failed");
    case Outcome::InternalError: return QStringLiteral("internal-error");
    case Outcome::LaunchFailed: return QStringLiteral("launch-failed");
    case Outcome::DeploymentFailure: return QStringLiteral("deployment-failure");
    case Outcome::Timeout: return QStringLiteral("timeout");
    case Outcome::InvalidOutput: return QStringLiteral("invalid-output");
    }
    return QStringLiteral("unknown");
}

// Describes the outcome for the user. The message of the backend is kept
// separate: it is the authoritative reason.
[[nodiscard]] inline QString outcomeDescription(Outcome outcome) {
    switch (outcome) {
    case Outcome::Ok:
        return QStringLiteral("the analysis completed");
    case Outcome::UsageError:
        return QStringLiteral("the backend was called with wrong arguments");
    case Outcome::TargetError:
        return QStringLiteral("the target does not exist or cannot be read");
    case Outcome::PartialSuccess:
        return QStringLiteral("the analysis is incomplete; the report states what is missing");
    case Outcome::OutputError:
        return QStringLiteral("the report or the database could not be written");
    case Outcome::VerificationFailed:
        return QStringLiteral("the verification found a discrepancy");
    case Outcome::InternalError:
        return QStringLiteral("the backend hit an unexpected error");
    case Outcome::LaunchFailed:
        return QStringLiteral("the backend could not be started");
    case Outcome::DeploymentFailure:
        return QStringLiteral("the installation is incomplete: a runtime library is missing");
    case Outcome::Timeout:
        return QStringLiteral("the backend was terminated after the time limit");
    case Outcome::InvalidOutput:
        return QStringLiteral("the backend did not return a valid JSON document");
    }
    return QString();
}

// The result of one run.
struct Result {
    Outcome outcome{Outcome::LaunchFailed};
    int exitCode{-1};
    QByteArray standardOutput;   // the raw stdout, always the JSON document
    QString standardError;        // the raw stderr, never JSON
    QJsonObject document;         // the parsed report, empty when there is none
    bool documentValid{false};    // true when stdout was a valid JSON object
    QString errorMessage;         // the reason of a launch failure or a timeout
};

// The completeness of a scan, read from the report of "batch".
//
// The exit code alone is not enough: a file that could only be read
// partially leaves the exit code at 0 (the scan visited every file). The
// numbers below are the only reliable answer to the question "was every
// file analysed completely?".
struct ScanCounts {
    int analysed{0};   // summary.files_analyzed
    int failed{0};     // summary.files_failed
    int partial{0};    // summary.files_partial
    bool truncated{false}; // the scan was stopped by --max-files

    [[nodiscard]] bool complete() const { return failed == 0 && partial == 0; }
};

// Reads the completeness of a scan out of the report. A missing field is
// read as 0 - a missing key is never an error.
[[nodiscard]] inline ScanCounts scanCounts(const QJsonObject& document) {
    ScanCounts counts;
    const QJsonObject summary = document.value(QStringLiteral("summary")).toObject();
    counts.analysed = summary.value(QStringLiteral("files_analyzed")).toInt();
    counts.failed = summary.value(QStringLiteral("files_failed")).toInt();
    counts.partial = summary.value(QStringLiteral("files_partial")).toInt();
    counts.truncated = document.value(QStringLiteral("truncated")).toBool();
    return counts;
}

// The status of the analysis of one file: "ok", "partial" or "failed".
// An empty string means that the entry has no status (a report of another
// schema version).
[[nodiscard]] inline QString fileStatus(const QJsonObject& document, int index) {
    const QJsonArray results = document.value(QStringLiteral("results")).toArray();
    if (index < 0 || index >= results.size()) {
        return QString();
    }
    return results.at(index).toObject().value(QStringLiteral("status")).toString();
}

// A small wrapper around QProcess for the short running commands.
class Client {
public:
    explicit Client(QString executable) : executable_(std::move(executable)) {}

    [[nodiscard]] const QString& executable() const { return executable_; }

    // Classifies an exit code of the backend. The contract is documented in
    // docs/API_CONTRACT.md, section 2.
    //
    // An exit code outside 0..6 does not come from the backend: the process
    // died before it could do its work. The measured cause is a missing
    // runtime library (STATUS_DLL_NOT_FOUND, 0xC0000135, which arrives as
    // the exit code 3221225781). The deployment is incomplete in that case.
    [[nodiscard]] static Outcome classify(int exitCode) {
        switch (exitCode) {
        case 0: return Outcome::Ok;
        case 1: return Outcome::InternalError;
        case 2: return Outcome::UsageError;
        case 3: return Outcome::TargetError;
        case 4: return Outcome::PartialSuccess;
        case 5: return Outcome::OutputError;
        case 6: return Outcome::VerificationFailed;
        default: return Outcome::DeploymentFailure;
        }
    }

    // Locates the backend relative to the directory of the GUI executable.
    // The portable folder keeps meowsec.exe next to the application, so the
    // path never depends on the working directory of the user.
    [[nodiscard]] static QString locateExecutable(const QString& applicationDirectory) {
        const QString candidate = QDir(applicationDirectory).filePath(QStringLiteral("meowsec.exe"));
        return QFileInfo::exists(candidate) ? candidate : QString();
    }

    // Runs the backend and waits for it. Use this only for the short
    // commands (version, deps, analyse of a single file). A long scan of a
    // folder belongs into an asynchronous QProcess (see example_07).
    [[nodiscard]] Result run(const QStringList& arguments, int timeoutMs = 60000) const {
        Result result;

        QProcess process;
        process.setProgram(executable_);
        // setArguments() passes the arguments directly to the process: there
        // is no shell and therefore no quoting to get right. A path with
        // spaces, a Unicode path or a path with a quote in it needs nothing
        // special.
        process.setArguments(arguments);
        // The working directory does not matter for the analysis: the backend
        // resolves the magic database, the YARA rules and the PDF helper
        // relative to its own executable. It is set anyway, so that a
        // relative path in the arguments means what the examiner expects.
        // An empty executable path (the backend was not found) is left
        // alone: QProcess would reject the working directory and the error
        // would be the wrong one.
        if (!executable_.isEmpty()) {
            process.setWorkingDirectory(QFileInfo(executable_).absolutePath());
        }
        process.setProcessChannelMode(QProcess::SeparateChannels);

        process.start();
        if (!process.waitForStarted(10000)) {
            result.outcome = Outcome::LaunchFailed;
            result.errorMessage = QStringLiteral("the process could not be started: %1").arg(process.errorString());
            return result;
        }

        if (!process.waitForFinished(timeoutMs)) {
            // The backend is stuck: it is terminated, never left behind.
            process.terminate();
            if (!process.waitForFinished(2000)) {
                process.kill();
                process.waitForFinished(2000);
            }
            result.outcome = Outcome::Timeout;
            result.errorMessage = QStringLiteral("the backend did not finish within %1 ms").arg(timeoutMs);
            result.standardOutput = process.readAllStandardOutput();
            result.standardError = QString::fromUtf8(process.readAllStandardError());
            return result;
        }

        result.standardOutput = process.readAllStandardOutput();
        result.standardError = QString::fromUtf8(process.readAllStandardError());
        result.exitCode = process.exitCode();
        result.outcome = classify(result.exitCode);

        // stdout carries exactly one JSON document. The parser never throws
        // and never aborts the application.
        QJsonParseError parseError{};
        const QJsonDocument parsed = QJsonDocument::fromJson(result.standardOutput, &parseError);
        if (parseError.error == QJsonParseError::NoError && parsed.isObject()) {
            result.document = parsed.object();
            result.documentValid = true;
        } else if (result.outcome == Outcome::Ok) {
            // A successful run that produced no JSON is not a success: the
            // report is missing.
            result.outcome = Outcome::InvalidOutput;
            result.errorMessage = QStringLiteral("the stdout of the backend is not a JSON document (%1)")
                                      .arg(parseError.errorString());
        }
        // A report that exists is a result, whatever the exit code says.
        // The GUI shows it and uses the exit code for the reaction.
        return result;
    }

private:
    QString executable_;
};

} // namespace meowsec
