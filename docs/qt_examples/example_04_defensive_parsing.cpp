// MeowSec - example 4: read a report defensively.
//
// The parsing strategy that lets one GUI read:
//   * a historical report of the schema 1.0,
//   * a report of the schema 1.1 with the key "format_extraction",
//   * a report of a future version with fields that this GUI does not know,
//   * a status value that this GUI does not know.
//
// The rules are:
//   1. every field is read with value() and a default, never with an index,
//   2. an unknown field is ignored, never an error,
//   3. an unknown status is shown as such, never as a success,
//   4. a missing optional key is not an error.
//
// The functions below are the ones the GUI should reuse verbatim.
//
// SPDX-License-Identifier: MIT
#include "meowsec_client.h"

#include <QJsonArray>
#include <QJsonObject>
#include <QJsonValue>

#include <QCoreApplication>
#include <QDebug>

namespace {

// The schema of the report. Unknown versions are accepted: the fields that
// the GUI reads are read the same way in every known version.
[[nodiscard]] QString schemaVersion(const QJsonObject& report) {
    return report.value(QStringLiteral("schema_version")).toString();
}

// A missing key returns an empty string; the caller decides what that means.
[[nodiscard]] QString text(const QJsonObject& object, const QString& key) {
    const QJsonValue value = object.value(key);
    return value.isString() ? value.toString() : QString();
}

[[nodiscard]] bool flag(const QJsonObject& object, const QString& key, bool fallback = false) {
    const QJsonValue value = object.value(key);
    return value.isBool() ? value.toBool() : fallback;
}

// The verdict of a file. An unknown value is returned unchanged, so that the
// GUI can show it instead of hiding it.
[[nodiscard]] QString verdict(const QJsonObject& file) {
    const QString value = text(file, QStringLiteral("verdict"));
    if (value == QLatin1String("not-suspicious") || value == QLatin1String("suspicious") ||
        value == QLatin1String("highly-suspicious") || value == QLatin1String("none")) {
        return value;
    }
    return value.isEmpty() ? QStringLiteral("unknown") : value;
}

// The status of the optional format inspection. The eight values are the
// contract of docs/API_CONTRACT.md, section 3.2. An unknown value is never
// treated as a success.
[[nodiscard]] QString formatStatus(const QJsonObject& file) {
    const QJsonValue value = file.value(QStringLiteral("format_extraction"));
    if (value.isUndefined()) {
        // The report of the schema 1.0, or a file of a format that no
        // optional engine handles. Both are normal.
        return QString();
    }
    if (!value.isObject()) {
        return QStringLiteral("unknown");
    }
    const QString status = value.toObject().value(QStringLiteral("status")).toString();
    static const QStringList known{QStringLiteral("ok"),   QStringLiteral("partial"),
                                   QStringLiteral("unsupported"), QStringLiteral("malformed"),
                                   QStringLiteral("size-limit-exceeded"), QStringLiteral("timeout"),
                                   QStringLiteral("tool-unavailable"), QStringLiteral("failed")};
    return known.contains(status) ? status : QStringLiteral("unknown (") + status + QStringLiteral(")");
}

} // namespace

int main(int argc, char* argv[]) {
    QCoreApplication app(argc, argv);

    const QString meowsec = meowsec::Client::locateExecutable(QCoreApplication::applicationDirPath());
    if (meowsec.isEmpty()) {
        qWarning() << "meowsec.exe was not found next to the application";
        return 1;
    }

    const QString target = argc > 1 ? QString::fromLocal8Bit(argv[1]) : QStringLiteral("C:/Evidence/sample.zip");
    const meowsec::Result result = meowsec::Client(meowsec).run(
        {QStringLiteral("analyze"), target, QStringLiteral("--compact")});

    if (!result.documentValid) {
        qWarning() << "there is no report:" << result.errorMessage;
        return 1;
    }

    const QJsonObject report = result.document;
    qInfo() << "schema:" << schemaVersion(report)
            << "(the GUI reads 1.0 and 1.1 with the same code)";

    const QJsonArray results = report.value(QStringLiteral("results")).toArray();
    for (const QJsonValue& value : results) {
        const QJsonObject file = value.toObject();

        qInfo() << "file    :" << text(file, QStringLiteral("path"));
        qInfo() << "verdict :" << verdict(file);
        qInfo() << "inspected:" << formatStatus(file);

        // The hashes may be absent (--no-hashes) or empty.
        const QJsonObject hashes = file.value(QStringLiteral("hashes")).toObject();
        const QString sha256 = text(hashes, QStringLiteral("sha256"));
        qInfo() << "sha256  :" << (sha256.isEmpty() ? QStringLiteral("(not computed)") : sha256);

        // The metadata provider names itself; a GUI never assumes that the
        // fields are complete.
        const QJsonObject metadata = file.value(QStringLiteral("metadata")).toObject();
        qInfo() << "metadata:" << text(metadata, QStringLiteral("provider"))
                << (flag(metadata, QStringLiteral("extracted")) ? QStringLiteral("(extracted)")
                                                                : QStringLiteral("(not extracted)"));
    }

    return 0;
}
