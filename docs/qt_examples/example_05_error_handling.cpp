// MeowSec - example 5: tell the outcomes apart.
//
// The question a GUI has to answer after every run is: what happened?
//
//   1. a valid report with an analysis error inside it,
//   2. a process that could not be launched,
//   3. a non zero exit code of the backend,
//   4. invalid or incomplete JSON,
//   5. a timeout or a forced termination.
//
// The five cases have different causes and different reactions. This example
// produces all of them on purpose.
//
// SPDX-License-Identifier: MIT
#include "meowsec_client.h"

#include <QJsonObject>

#include <QCoreApplication>
#include <QDebug>
#include <QDir>
#include <QFileInfo>
#include <QTemporaryDir>

namespace {

// The reaction of the GUI for an outcome. This is the mapping that the
// integration checklist of docs/INTEGRATION_HANDOFF.md asks for.
[[nodiscard]] QString reaction(const meowsec::Result& result) {
    switch (result.outcome) {
    case meowsec::Outcome::Ok:
        // The report is complete. The report itself may still contain
        // findings; a finding is an indicator, not an error.
        return QStringLiteral("show the report");
    case meowsec::Outcome::PartialSuccess:
        // The report is usable but incomplete. The "errors" array of the
        // report says why.
        return QStringLiteral("show the report and mark it as incomplete");
    case meowsec::Outcome::TargetError:
        // Two different cases share this exit code: the target does not
        // exist (stdout is empty) and the target could not be analysed
        // (stdout holds a report whose file entry has the status "failed").
        // The presence of the report decides what the GUI shows.
        return result.documentValid
                   ? QStringLiteral("the target could not be analysed: show the report and its status_message")
                   : QStringLiteral("the file or the folder is gone: show the message of stderr");
    case meowsec::Outcome::UsageError:
        return QStringLiteral("the GUI built the command wrong: log the arguments");
    case meowsec::Outcome::OutputError:
        return QStringLiteral("the report or the database could not be written: show stderr");
    case meowsec::Outcome::VerificationFailed:
        // The verification is not a crash: the document says what did not
        // match. This is a result, not an error of the application.
        return QStringLiteral("show the verification result");
    case meowsec::Outcome::InternalError:
        return QStringLiteral("show the message of stderr and report the failure");
    case meowsec::Outcome::LaunchFailed:
        return QStringLiteral("meowsec.exe is missing or cannot be started: check the installation");
    case meowsec::Outcome::DeploymentFailure:
        // The exit code is outside 0..6: the Windows loader stopped the
        // process before it could run. A runtime library next to
        // meowsec.exe is missing.
        return QStringLiteral("the installation is incomplete: a runtime library is missing");
    case meowsec::Outcome::Timeout:
        return QStringLiteral("the analysis was terminated after the time limit");
    case meowsec::Outcome::InvalidOutput:
        return QStringLiteral("the backend produced no valid report: report the failure");
    }
    return QString();
}

} // namespace

int main(int argc, char* argv[]) {
    QCoreApplication app(argc, argv);

    const QString meowsec = meowsec::Client::locateExecutable(QCoreApplication::applicationDirPath());
    if (meowsec.isEmpty()) {
        qWarning() << "meowsec.exe was not found next to the application";
        return 1;
    }
    const meowsec::Client client(meowsec);

    QTemporaryDir temporary;
    const QString missing = temporary.path() + QStringLiteral("/does-not-exist.bin");

    struct Scenario {
        QString name;
        QStringList arguments;
        QString description;
    };
    const QList<Scenario> scenarios{
        {QStringLiteral("the target does not exist"),
         {QStringLiteral("analyze"), missing, QStringLiteral("--compact")},
         QStringLiteral("exit code 3, stdout is empty: nothing to show")},
        {QStringLiteral("the target exists but cannot be analysed"),
         {QStringLiteral("analyze"), QDir::currentPath(), QStringLiteral("--compact")},
         QStringLiteral("exit code 3, stdout holds a report with the status failed")},
        {QStringLiteral("the arguments are wrong"),
         {QStringLiteral("analyze"), QStringLiteral("--no-such-option"), QStringLiteral("--compact")},
         QStringLiteral("exit code 2, stdout is empty: the backend rejected the arguments")},
        {QStringLiteral("a verification of a missing manifest"),
         {QStringLiteral("verify"), QStringLiteral("--manifest"), missing, QStringLiteral("--compact")},
         QStringLiteral("exit code 3: the manifest does not exist")},
    };

    for (const Scenario& scenario : scenarios) {
        const meowsec::Result result = client.run(scenario.arguments);
        qInfo().noquote() << "==" << scenario.name << "-";
        qInfo() << "   outcome  :" << meowsec::outcomeName(result.outcome);
        qInfo() << "   exit code:" << result.exitCode;
        qInfo() << "   json     :" << (result.documentValid ? QStringLiteral("yes") : QStringLiteral("no"));
        qInfo() << "   reaction :" << reaction(result);
        if (!result.standardError.isEmpty()) {
            qInfo().noquote() << "   stderr   :" << result.standardError.trimmed();
        }
        qInfo() << "   expected :" << scenario.description;
    }

    // The backend cannot be started at all: the executable does not exist.
    // locateExecutable() returns an empty string in that case, and the
    // process cannot be started.
    const meowsec::Client missingBackend(meowsec::Client::locateExecutable(QStringLiteral("C:/nowhere")));
    const meowsec::Result failed = missingBackend.run({QStringLiteral("version")});
    qInfo() << "== the backend is missing";
    qInfo() << "   outcome  :" << meowsec::outcomeName(failed.outcome);
    qInfo() << "   reaction :" << reaction(failed);

    return 0;
}
