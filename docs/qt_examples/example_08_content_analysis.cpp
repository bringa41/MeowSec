// MeowSec - example 8: content analysis deep dives ("strings" and "entropy").
//
// Both commands examine one file on demand (they never run inside "batch")
// and emit dedicated schema 1.0 document families ("meowsec-strings" and
// "meowsec-entropy") without changing the schema 1.1 analysis report.
//
// Important GUI rules:
//   * Exit code 0 means a document was produced; read "status" ("ok",
//     "partial", "size-limit-exceeded", "failed") for completeness.
//   * Never classify extracted strings as URLs/IOCs/malware or treat high
//     entropy as proof of encryption or maliciousness.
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

    const QString target = argc > 1 ? QString::fromLocal8Bit(argv[1]) : QStringLiteral("C:/Evidence/sample.bin");
    const meowsec::Client client(meowsec);

    // 1. Readable strings extraction (meowsec-strings, schema 1.0).
    const meowsec::Result stringsRes = client.run({QStringLiteral("strings"), target, QStringLiteral("--compact")});
    if (!stringsRes.documentValid) {
        qWarning() << "strings failed:" << meowsec::outcomeName(stringsRes.outcome) << stringsRes.standardError;
        return 1;
    }
    qInfo() << "document_type:" << stringsRes.document.value(QStringLiteral("document_type")).toString();
    qInfo() << "status       :" << stringsRes.document.value(QStringLiteral("status")).toString();
    qInfo() << "truncated    :" << stringsRes.document.value(QStringLiteral("truncated")).toBool();
    const QJsonArray strings = stringsRes.document.value(QStringLiteral("strings")).toArray();
    qInfo() << "strings count:" << strings.size();
    for (int i = 0; i < strings.size() && i < 10; ++i) {
        const QJsonObject item = strings.at(i).toObject();
        qInfo().noquote() << "  off=" << item.value(QStringLiteral("offset")).toVariant().toLongLong()
                          << "[" << item.value(QStringLiteral("encoding")).toString() << "]"
                          << item.value(QStringLiteral("text")).toString();
    }

    // 2. Shannon entropy analysis (meowsec-entropy, schema 1.0).
    const meowsec::Result entropyRes = client.run({QStringLiteral("entropy"), target, QStringLiteral("--compact")});
    if (!entropyRes.documentValid) {
        qWarning() << "entropy failed:" << meowsec::outcomeName(entropyRes.outcome) << entropyRes.standardError;
        return 1;
    }
    const QJsonObject whole = entropyRes.document.value(QStringLiteral("whole_file")).toObject();
    qInfo() << "document_type:" << entropyRes.document.value(QStringLiteral("document_type")).toString();
    qInfo() << "status       :" << entropyRes.document.value(QStringLiteral("status")).toString();
    qInfo() << "whole entropy:" << whole.value(QStringLiteral("entropy")).toDouble() << "bits/byte";
    qInfo() << "sampled      :" << entropyRes.document.value(QStringLiteral("sampled")).toBool();
    qInfo() << "blocks shown :" << entropyRes.document.value(QStringLiteral("blocks")).toArray().size();
    return 0;
}
