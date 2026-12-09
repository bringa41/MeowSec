// MeowSec - example 1: launch the backend and read the version.
//
// Shows the three steps every integration needs:
//   1. locate meowsec.exe relative to the application directory,
//   2. pass the arguments without any shell quoting,
//   3. read stdout and stderr separately and use the exit code.
//
// SPDX-License-Identifier: MIT
#include "meowsec_client.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

#include <QCoreApplication>
#include <QDebug>

int main(int argc, char* argv[]) {
    QCoreApplication app(argc, argv);

    // The directory of the GUI executable. QCoreApplication::applicationDirPath()
    // returns it, so the backend is found next to the application.
    const QString meowsec = meowsec::Client::locateExecutable(QCoreApplication::applicationDirPath());
    if (meowsec.isEmpty()) {
        qWarning() << "meowsec.exe was not found next to the application: "
                   << QCoreApplication::applicationDirPath();
        return 1;
    }
    qInfo() << "the backend is:" << meowsec;

    const meowsec::Result result = meowsec::Client(meowsec).run({QStringLiteral("version"), QStringLiteral("--compact")});

    // The stderr of the backend is never JSON. It carries the progress lines
    // and the error messages. It must not be parsed.
    if (!result.standardError.isEmpty()) {
        qInfo().noquote() << "stderr:" << result.standardError;
    }

    qInfo() << "outcome :" << meowsec::outcomeName(result.outcome) << "-" << meowsec::outcomeDescription(result.outcome);
    qInfo() << "exit code:" << result.exitCode;

    if (result.documentValid) {
        const QJsonObject tool = result.document.value(QStringLiteral("tool")).toObject();
        qInfo() << "version :" << tool.value(QStringLiteral("name")).toString() << tool.value(QStringLiteral("version")).toString();
        const QJsonArray features = result.document.value(QStringLiteral("features")).toArray();
        qInfo() << "features:" << features.size();
    }

    return result.outcome == meowsec::Outcome::Ok ? 0 : 1;
}
