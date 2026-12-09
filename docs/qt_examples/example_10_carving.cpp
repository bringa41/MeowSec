// MeowSec - example 10: bounded native file carving ("carve").
//
// Emits document family "meowsec-carving" (schema 1.0).
//
// Important GUI safety rules:
//   * Default mode is scan-only (writes nothing). Always scan first and show
//     the examiner the candidates and limitations before offering export.
//   * Export requires explicit user selection (--export <id> or --export-all)
//     AND an explicit destination directory (--output-dir <dir>).
//   * Exit code 4 (PartialSuccess) with export status "already-exists" means
//     an existing file was protected from overwrite (atomic CREATE_NEW).
//   * Never auto-open, execute, or extract carved files from the GUI.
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

    const QString target = argc > 1 ? QString::fromLocal8Bit(argv[1]) : QStringLiteral("C:/Evidence/blob.bin");
    const QString outputDir = argc > 2 ? QString::fromLocal8Bit(argv[2]) : QString();
    const meowsec::Client client(meowsec);

    QStringList args = {QStringLiteral("carve"), target, QStringLiteral("--compact")};
    if (!outputDir.isEmpty()) {
        // Opt-in export only when the examiner explicitly chooses a destination.
        args << QStringLiteral("--export-all") << QStringLiteral("--output-dir") << outputDir;
    }

    const meowsec::Result res = client.run(args);
    if (!res.documentValid) {
        qWarning() << "carve failed:" << meowsec::outcomeName(res.outcome) << res.standardError;
        return 1;
    }

    const QJsonObject summary = res.document.value(QStringLiteral("summary")).toObject();
    qInfo() << "document_type:" << res.document.value(QStringLiteral("document_type")).toString();
    qInfo() << "status       :" << res.document.value(QStringLiteral("status")).toString();
    qInfo() << "outcome      :" << meowsec::outcomeName(res.outcome);
    qInfo() << "candidates   :" << summary.value(QStringLiteral("candidates_total")).toInt()
            << "(valid:" << summary.value(QStringLiteral("candidates_valid")).toInt() << ")";

    const QJsonArray candidates = res.document.value(QStringLiteral("candidates")).toArray();
    for (const QJsonValue& item : candidates) {
        const QJsonObject c = item.toObject();
        qInfo().noquote() << "  " << c.value(QStringLiteral("id")).toString()
                          << c.value(QStringLiteral("format")).toString()
                          << "off=" << c.value(QStringLiteral("offset")).toVariant().toLongLong()
                          << "size=" << c.value(QStringLiteral("size_bytes")).toVariant().toLongLong()
                          << "validation=" << c.value(QStringLiteral("validation_status")).toString();
    }

    const QJsonArray exports = res.document.value(QStringLiteral("exports")).toArray();
    for (const QJsonValue& item : exports) {
        const QJsonObject e = item.toObject();
        const QString status = e.value(QStringLiteral("status")).toString();
        qInfo().noquote() << "  export" << e.value(QStringLiteral("candidate_id")).toString()
                          << "status=" << status
                          << "path=" << e.value(QStringLiteral("output_path")).toString();
        if (status == QLatin1String("already-exists")) {
            qWarning() << "  existing file was preserved (MeowSec never overwrites)";
        }
    }
    return 0;
}
