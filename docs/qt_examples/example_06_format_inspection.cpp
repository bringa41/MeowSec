// MeowSec - example 6: show the result of the optional format inspection.
//
// The key "format_extraction" exists since the schema 1.1 and describes the
// optional inspection of an archive (libarchive), a PDF document (QPDF in a
// helper process), or an audio/video container (MediaInfoLib in a helper
// process). The three states a GUI has to distinguish:
//
//   * the key is not there: the report has the schema 1.0, or the file is of
//     a format that no optional engine handles. Nothing to show.
//   * the status is "ok", "partial", "unsupported" or "malformed": the engine
//     ran. The result is engine specific.
//   * the status is "tool-unavailable", "timeout" or "failed": the engine
//     could not be used. The analysis of the file is complete; only the
//     additional information is missing.
//
// SPDX-License-Identifier: MIT
#include "meowsec_client.h"

#include <QJsonArray>
#include <QJsonObject>
#include <QJsonValue>

#include <QCoreApplication>
#include <QDebug>

namespace {

void showInspection(const QJsonObject& file) {
    const QJsonValue value = file.value(QStringLiteral("format_extraction"));
    if (value.isUndefined()) {
        qInfo() << "  no optional inspection in this report";
        return;
    }
    if (!value.isObject()) {
        qInfo() << "  the optional inspection has an unexpected shape";
        return;
    }
    const QJsonObject inspection = value.toObject();

    const QString status = inspection.value(QStringLiteral("status")).toString();
    const QString engine = inspection.value(QStringLiteral("engine")).toString();
    const QJsonValue version = inspection.value(QStringLiteral("engine_version"));
    qInfo() << "  status  :" << status;
    qInfo() << "  engine  :" << engine
            << (version.isString() ? version.toString() : QStringLiteral("(version unknown)"));

    // The result is engine specific: the archive engine reports a list of
    // entries, the PDF engine reports the structure of a document.
    const QJsonValue result = inspection.value(QStringLiteral("result"));
    if (result.isNull() || !result.isObject()) {
        qInfo() << "  result  : (none)";
    } else {
        const QJsonObject details = result.toObject();
        if (engine == QLatin1String("libarchive")) {
            qInfo() << "  format  :" << details.value(QStringLiteral("archive_format")).toString();
            qInfo() << "  entries :" << details.value(QStringLiteral("entry_count")).toInt();
            if (details.value(QStringLiteral("entries_truncated")).toBool()) {
                qInfo() << "  the list is truncated: the archive has more entries";
            }
            const QJsonArray entries = details.value(QStringLiteral("entries")).toArray();
            int shown = 0;
            for (const QJsonValue& entryValue : entries) {
                if (shown++ >= 10) {
                    qInfo() << "  ..." << entries.size() - 10 << "more entries";
                    break;
                }
                const QJsonObject entry = entryValue.toObject();
                const QJsonObject flags = entry.value(QStringLiteral("flags")).toObject();
                QString note;
                if (flags.value(QStringLiteral("traversal_path")).toBool()) {
                    note = QStringLiteral("  [path traversal observed]");
                } else if (flags.value(QStringLiteral("absolute_path")).toBool()) {
                    note = QStringLiteral("  [absolute path observed]");
                }
                qInfo().noquote() << "   -" << entry.value(QStringLiteral("path")).toString() << note;
            }
        } else if (engine == QLatin1String("qpdf")) {
            qInfo() << "  version :" << details.value(QStringLiteral("pdf_version")).toString();
            qInfo() << "  pages   :" << details.value(QStringLiteral("page_count")).toInt();
            qInfo() << "  encrypted:" << (details.value(QStringLiteral("encrypted")).toBool() ? "yes" : "no");
        } else if (engine == QLatin1String("mediainfo")) {
            const QJsonObject general = details.value(QStringLiteral("general")).toObject();
            const QJsonObject counts = details.value(QStringLiteral("stream_counts")).toObject();
            qInfo() << "  container:" << general.value(QStringLiteral("format")).toString();
            qInfo() << "  streams  : video=" << counts.value(QStringLiteral("video")).toInt()
                    << "audio=" << counts.value(QStringLiteral("audio")).toInt()
                    << "text=" << counts.value(QStringLiteral("text")).toInt();
            for (const QJsonValue& v : details.value(QStringLiteral("video_streams")).toArray()) {
                const QJsonObject s = v.toObject();
                qInfo().noquote() << "   - video:" << s.value(QStringLiteral("format")).toString()
                                  << s.value(QStringLiteral("width")).toVariant().toString() << "x"
                                  << s.value(QStringLiteral("height")).toVariant().toString();
            }
            for (const QJsonValue& a : details.value(QStringLiteral("audio_streams")).toArray()) {
                const QJsonObject s = a.toObject();
                qInfo().noquote() << "   - audio:" << s.value(QStringLiteral("format")).toString()
                                  << s.value(QStringLiteral("sampling_rate")).toVariant().toString() << "Hz";
            }
            if (details.value(QStringLiteral("truncated")).toBool()) {
                qInfo() << "  note     : bounded streaming budget or stream cap was reached (partial)";
            }
        } else {
            qInfo() << "  unrecognised engine payload (preserved defensively):" << engine;
        }
    }

    // The errors and the notes are plain strings.
    const QJsonArray errors = inspection.value(QStringLiteral("errors")).toArray();
    for (const QJsonValue& error : errors) {
        qWarning().noquote() << "  error:" << error.toString();
    }
    const QJsonArray notes = inspection.value(QStringLiteral("notes")).toArray();
    for (const QJsonValue& note : notes) {
        qInfo().noquote() << "  note :" << note.toString();
    }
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
    const meowsec::Result result =
        meowsec::Client(meowsec).run({QStringLiteral("analyze"), target, QStringLiteral("--compact")});
    if (!result.documentValid) {
        qWarning() << "there is no report:" << result.errorMessage;
        return 1;
    }

    const QJsonArray results = result.document.value(QStringLiteral("results")).toArray();
    for (const QJsonValue& value : results) {
        showInspection(value.toObject());
    }
    return 0;
}
