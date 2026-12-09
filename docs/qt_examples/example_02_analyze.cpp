// MeowSec - example 2: analyse one file and read the report.
//
// The path is passed as it is: a path with spaces, a Unicode path and a path
// with a quote in it need no special treatment, because QProcess passes the
// arguments directly to the process.
//
// SPDX-License-Identifier: MIT
#include "meowsec_client.h"

#include <QJsonArray>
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

    // The file to analyse. Replace it with the file the examiner selected.
    const QString target = argc > 1 ? QString::fromLocal8Bit(argv[1])
                                     : QStringLiteral("C:/Evidence/sample.zip");

    // --compact keeps the response small; the parser does not care.
    const meowsec::Result result = meowsec::Client(meowsec).run(
        {QStringLiteral("analyze"), target, QStringLiteral("--compact")});

    qInfo() << "outcome:" << meowsec::outcomeName(result.outcome);
    if (!result.documentValid) {
        qWarning() << "there is no report:" << result.errorMessage;
        qWarning().noquote() << "stderr:" << result.standardError;
        return 1;
    }

    // The report of the analysis. The keys are documented in
    // docs/API_CONTRACT.md, section 3.1.
    const QJsonObject report = result.document;
    const QJsonArray results = report.value(QStringLiteral("results")).toArray();
    if (results.isEmpty()) {
        qWarning() << "the report contains no result";
        return 1;
    }
    const QJsonObject file = results.first().toObject();

    qInfo() << "path   :" << file.value(QStringLiteral("path")).toString();
    qInfo() << "type   :" << file.value(QStringLiteral("type")).toObject().value(QStringLiteral("id")).toString();
    qInfo() << "verdict:" << file.value(QStringLiteral("verdict")).toString();
    qInfo() << "status :" << file.value(QStringLiteral("status")).toString();

    const QJsonObject hashes = file.value(QStringLiteral("hashes")).toObject();
    qInfo() << "sha256 :" << hashes.value(QStringLiteral("sha256")).toString();
    qInfo() << "md5    :" << hashes.value(QStringLiteral("md5")).toString();

    // The findings are indicators, never a verdict about the file.
    const QJsonArray findings = file.value(QStringLiteral("findings")).toArray();
    qInfo() << "findings:" << findings.size();
    for (const QJsonValue& value : findings) {
        const QJsonObject finding = value.toObject();
        qInfo().noquote() << "  -" << finding.value(QStringLiteral("severity")).toString()
                          << finding.value(QStringLiteral("rule_id")).toString() << ":"
                          << finding.value(QStringLiteral("evidence")).toString();
    }

    return result.outcome == meowsec::Outcome::Ok ? 0 : 1;
}
