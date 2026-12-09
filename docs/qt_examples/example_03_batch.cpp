// MeowSec - example 3: scan a folder.
//
// A batch scan is the long operation of the tool. This example runs it
// synchronously for the sake of simplicity; example 7 shows the asynchronous
// variant that a GUI should use.
//
// The size of the answer grows with the number of files and with the number
// of entries of the archives in the folder. A GUI should therefore read the
// answer only once the process has finished.
//
// SPDX-License-Identifier: MIT
#include "meowsec_client.h"

#include <QJsonObject>
#include <QJsonValue>

#include <QCoreApplication>
#include <QDebug>

int main(int argc, char* argv[]) {
    QCoreApplication app(argc, argv);

    const QString meowsec = meowsec::Client::locateExecutable(QCoreApplication::applicationDirPath());
    if (meowsec.isEmpty()) {
        qWarning() << "meowsec.exe was not found next to the application";
        return 1;
    }

    const QString folder = argc > 1 ? QString::fromLocal8Bit(argv[1]) : QStringLiteral("C:/Evidence");
    const int timeoutMs = 10 * 60 * 1000; // ten minutes for a big folder

    const meowsec::Result result = meowsec::Client(meowsec).run(
        {QStringLiteral("batch"), folder, QStringLiteral("--compact"), QStringLiteral("--quiet"),
         QStringLiteral("--max-files"), QStringLiteral("5000")},
        timeoutMs);

    qInfo() << "outcome:" << meowsec::outcomeName(result.outcome);
    if (!result.documentValid) {
        qWarning() << "there is no report:" << result.errorMessage;
        return 1;
    }

    const QJsonObject summary = result.document.value(QStringLiteral("summary")).toObject();
    qInfo() << "files analysed:" << summary.value(QStringLiteral("files_analyzed")).toInt();
    qInfo() << "files failed  :" << summary.value(QStringLiteral("files_failed")).toInt();
    qInfo() << "files partial :" << summary.value(QStringLiteral("files_partial")).toInt();
    qInfo() << "findings      :" << summary.value(QStringLiteral("findings_total")).toInt();
    qInfo() << "verdict       :" << summary.value(QStringLiteral("verdict")).toString();

    // The exit code 0 does NOT mean that every file was read completely.
    // A file that exists but could only be read partially is counted in
    // files_partial and carries the status "partial" in its own entry; the
    // scan itself was complete, so the exit code stays 0. The GUI has to
    // look into the report - see docs/QT_INTEGRATION.md, section 5.3.
    if (summary.value(QStringLiteral("files_partial")).toInt() > 0 ||
        summary.value(QStringLiteral("files_failed")).toInt() > 0) {
        qWarning() << "the scan ran, but not every file was read completely";
    }

    // The errors array carries the failures of the scan. An incomplete scan
    // (the scan was stopped, a directory could not be read, a symbolic link
    // was skipped) is reported with the exit code 4 and the report is still
    // usable.
    const QJsonArray errors = result.document.value(QStringLiteral("errors")).toArray();
    for (const QJsonValue& value : errors) {
        qWarning().noquote() << "  error:" << value.toString();
    }

    return result.outcome == meowsec::Outcome::Ok || result.outcome == meowsec::Outcome::PartialSuccess ? 0 : 1;
}
