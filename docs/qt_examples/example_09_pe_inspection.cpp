// MeowSec - example 9: static PE structure inspection ("pe").
//
// Emits document family "meowsec-pe" (schema 1.0). The backend never loads or
// executes the file.
//
// Important GUI rules:
//   * "unsupported" (not a PE image) and "malformed" (damaged PE) arrive with
//     exit code 0: they are normal results, never launch/tool failures.
//   * Structural anomalies are observations, never a maliciousness verdict or
//     risk score.
//
// SPDX-License-Identifier: MIT
#include "meowsec_client.h"

#include <QCoreApplication>
#include <QDebug>
#include <QJsonArray>
#include <QJsonObject>

int main(int argc, char* argv[]) {
    QCoreApplication app(argc, argv);

    const QString meowsec = meowsec::Client::locateExecutable(QCoreApplication::applicationDirPath());
    if (meowsec.isEmpty()) {
        qWarning() << "meowsec.exe was not found next to the application";
        return 1;
    }

    const QString target = argc > 1 ? QString::fromLocal8Bit(argv[1]) : QStringLiteral("C:/Evidence/sample.exe");
    const meowsec::Result res =
        meowsec::Client(meowsec).run({QStringLiteral("pe"), target, QStringLiteral("--compact")});

    if (!res.documentValid) {
        qWarning() << "pe failed:" << meowsec::outcomeName(res.outcome) << res.standardError;
        return 1;
    }

    const QString status = res.document.value(QStringLiteral("status")).toString();
    qInfo() << "document_type:" << res.document.value(QStringLiteral("document_type")).toString();
    qInfo() << "status       :" << status;

    if (status == QLatin1String("unsupported") || status == QLatin1String("malformed")) {
        qInfo() << "the file is not a well-formed PE image; showing status honestly without an error dialog";
        return 0;
    }

    const QJsonObject coff = res.document.value(QStringLiteral("coff_header")).toObject();
    const QJsonObject opt = res.document.value(QStringLiteral("optional_header")).toObject();
    const QJsonObject sections = res.document.value(QStringLiteral("sections")).toObject();
    const QJsonObject imports = res.document.value(QStringLiteral("imports")).toObject();
    const QJsonArray anomalies = res.document.value(QStringLiteral("anomalies")).toArray();

    qInfo() << "machine      :" << coff.value(QStringLiteral("machine_name")).toString()
            << coff.value(QStringLiteral("machine")).toString();
    qInfo() << "format       :" << opt.value(QStringLiteral("format")).toString();
    qInfo() << "sections     :" << sections.value(QStringLiteral("count")).toInt();
    qInfo() << "import DLLs  :" << imports.value(QStringLiteral("dll_count")).toInt();
    qInfo() << "anomalies    :" << anomalies.size();
    for (const QJsonValue& item : anomalies) {
        const QJsonObject anom = item.toObject();
        qInfo().noquote() << "  [" << anom.value(QStringLiteral("code")).toString() << "]"
                          << anom.value(QStringLiteral("message")).toString();
    }
    return 0;
}
