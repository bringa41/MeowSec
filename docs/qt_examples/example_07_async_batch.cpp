// MeowSec - example 7: a long operation without freezing the interface.
//
// The batch scan of a big folder takes minutes. The GUI must stay
// responsive, show the progress and let the examiner cancel the run.
//
// The backend writes one progress line per file to stderr:
//
//   meowsec: analysing <path> (12/340)
//
// The line format is a hint, not a contract: the GUI should parse it
// defensively and must not depend on it.
//
// SPDX-License-Identifier: MIT
#include "meowsec_client.h"

#include <QJsonDocument>
#include <QJsonObject>

#include <QCoreApplication>
#include <QDebug>
#include <QFileInfo>
#include <QProcess>
#include <QRegularExpression>
#include <QTimer>

int main(int argc, char* argv[]) {
    QCoreApplication app(argc, argv);

    const QString meowsec = meowsec::Client::locateExecutable(QCoreApplication::applicationDirPath());
    if (meowsec.isEmpty()) {
        qWarning() << "meowsec.exe was not found next to the application";
        return 1;
    }

    const QString folder = argc > 1 ? QString::fromLocal8Bit(argv[1]) : QStringLiteral("C:/Evidence");

    QProcess process;
    process.setProgram(meowsec);
    // The arguments are passed directly, without a shell.
    process.setArguments({QStringLiteral("batch"), folder, QStringLiteral("--compact"), QStringLiteral("--max-files"),
                           QStringLiteral("5000")});
    process.setWorkingDirectory(QFileInfo(meowsec).absolutePath());
    // stdout and stderr stay apart. stdout is the JSON report, stderr is the
    // progress and the diagnostics. Joining them would destroy the report.
    process.setProcessChannelMode(QProcess::SeparateChannels);

    QByteArray standardOutput;
    QString progressLine;
    int lastSeen = 0;
    int lastTotal = 0;
    bool cancelled = false;

    // The progress line of the backend: "meowsec: analysing <path> (12/340)".
    const QRegularExpression progressPattern(QStringLiteral("\\((\\d+)/(\\d+)\\)"));
    QObject::connect(&process, &QProcess::readyReadStandardError, &process, [&]() {
        const QString chunk = QString::fromUtf8(process.readAllStandardError());
        progressLine += chunk;
        // The backend writes one line per file; the last complete line of the
        // buffer carries the progress.
        const int lastNewline = progressLine.lastIndexOf(QLatin1Char('\n'));
        if (lastNewline < 0) {
            return;
        }
        const QString line = progressLine.left(lastNewline);
        progressLine.remove(0, lastNewline + 1);

        const QRegularExpressionMatch match = progressPattern.match(line);
        if (match.hasMatch()) {
            lastSeen = match.captured(1).toInt();
            lastTotal = match.captured(2).toInt();
            qInfo() << "progress:" << lastSeen << "/" << lastTotal;
        }
    });

    QObject::connect(&process, &QProcess::readyReadStandardOutput, &process, [&]() {
        standardOutput += process.readAllStandardOutput();
    });

    QObject::connect(&process, &QProcess::errorOccurred, &process, [&](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart) {
            qWarning() << "the backend could not be started:" << process.errorString();
            app.exit(2);
        }
    });

    QObject::connect(&process, &QProcess::finished, &app, [&](int exitCode, QProcess::ExitStatus status) {
        standardOutput += process.readAllStandardOutput();
        const QString errorText = QString::fromUtf8(process.readAllStandardError());

        if (cancelled) {
            qInfo() << "the run was cancelled by the examiner";
            app.exit(0);
            return;
        }
        if (status == QProcess::CrashExit) {
            qWarning() << "the backend crashed with the code" << exitCode;
            app.exit(1);
            return;
        }

        const meowsec::Outcome outcome = meowsec::Client::classify(exitCode);
        qInfo() << "outcome:" << meowsec::outcomeName(outcome) << "exit code:" << exitCode;
        if (!errorText.isEmpty()) {
            qInfo().noquote() << "stderr:" << errorText.trimmed();
        }

        // The report is read only now, after the process has finished. For a
        // big folder it is large: the GUI should parse it once and keep the
        // parts it needs.
        QJsonParseError parseError{};
        const QJsonDocument parsed = QJsonDocument::fromJson(standardOutput, &parseError);
        if (parseError.error != QJsonParseError::NoError || !parsed.isObject()) {
            qWarning() << "there is no report:" << parseError.errorString();
            app.exit(1);
            return;
        }
        const QJsonObject report = parsed.object();
        const QJsonObject summary = report.value(QStringLiteral("summary")).toObject();
        qInfo() << "files analysed:" << summary.value(QStringLiteral("files_analyzed")).toInt();
        app.exit(outcome == meowsec::Outcome::Ok ? 0 : 1);
    });

    process.start();
    if (!process.waitForStarted(10000)) {
        qWarning() << "the backend could not be started:" << process.errorString();
        return 2;
    }

    // A cancel button calls this lambda: the process is asked to stop and is
    // killed if it does not.
    QObject::connect(&app, &QCoreApplication::aboutToQuit, &app, [&]() {
        cancelled = true;
        if (process.state() != QProcess::NotRunning) {
            process.terminate();
            if (!process.waitForFinished(3000)) {
                process.kill();
                process.waitForFinished(2000);
            }
        }
    });

    // The event loop of the application keeps the interface alive. In a GUI
    // this is the main loop; nothing has to be waited for here.
    const QTimer heartbeat; // keeps the example self contained
    QObject::connect(&heartbeat, &QTimer::timeout, []() {});
    heartbeat.start(1000);

    return app.exec();
}
