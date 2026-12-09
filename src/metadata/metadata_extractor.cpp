#include "meowsec/metadata_extractor.hpp"

#include "meowsec/dependency_registry.hpp"

namespace meowsec {

MetadataExtractor::MetadataExtractor() {
    bool hasExifTool = false;
    bool hasExiv2 = false;

    if (auto exiftool = createExifToolProvider()) {
        if (exiftool->available()) {
            hasExifTool = true;
            providerName_ = exiftool->name();
            providerStatus_ = exiftool->statusText();
            providers_.push_back(std::move(exiftool));
        }
    }

    if (auto exiv2 = createExiv2Provider()) {
        if (exiv2->available()) {
            hasExiv2 = true;
            if (providers_.empty()) {
                providerName_ = exiv2->name();
                providerStatus_ = exiv2->statusText();
            }
            providers_.push_back(std::move(exiv2));
        }
    }

    auto builtin = createBuiltinMetadataProvider();
    if (providers_.empty()) {
        providerName_ = builtin->name();
        providerStatus_ = builtin->statusText();
    }
    providers_.push_back(std::move(builtin));

    if (!hasExifTool && hasExiv2) {
        warnings_.emplace_back(
            "ExifTool is not installed. Image metadata (EXIF, IPTC, XMP) is extracted by the Exiv2 helper; "
            "non-image document properties were NOT extracted by ExifTool (built-in reader is used as fallback).");
    } else if (!hasExifTool && !hasExiv2) {
        warnings_.emplace_back(
            "ExifTool is not installed and the Exiv2 helper is unavailable. Metadata was produced by the built-in "
            "reader only; full EXIF/XMP/document property extraction was NOT performed.");
    }
}

MetadataExtractor::MetadataExtractor(std::vector<std::unique_ptr<IMetadataProvider>> providers)
    : providers_(std::move(providers)) {
    for (const auto& provider : providers_) {
        if (provider && provider->available()) {
            providerName_ = provider->name();
            providerStatus_ = provider->statusText();
            break;
        }
    }
}

MetadataBundle MetadataExtractor::extract(const std::filesystem::path& file) const {
    MetadataBundle result;
    std::vector<std::string> priorNotes;

    for (std::size_t idx = 0; idx < providers_.size(); ++idx) {
        const auto& provider = providers_[idx];
        if (!provider || !provider->available()) {
            continue;
        }
        MetadataBundle bundle = provider->extract(file);
        if (bundle.extracted) {
            bundle.provider = provider->name();
            result = std::move(bundle);

            // Preserve diagnostic notes from higher-priority providers that
            // attempted and failed before fallback succeeded.
            for (const auto& note : priorNotes) {
                result.notes.push_back(note);
            }

            // Merge supplementary built-in facts under non-colliding keys so
            // nothing from the primary provider is lost.
            if (provider->name() != "builtin") {
                for (std::size_t j = idx + 1; j < providers_.size(); ++j) {
                    if (!providers_[j] || providers_[j]->name() != "builtin" || !providers_[j]->available()) {
                        continue;
                    }
                    MetadataBundle extra = providers_[j]->extract(file);
                    if (!extra.extracted) {
                        continue;
                    }
                    for (auto item = extra.fields.begin(); item != extra.fields.end(); ++item) {
                        if (!result.fields.contains(item.key())) {
                            result.fields[item.key()] = item.value();
                        }
                    }
                }
            }
            return result;
        }
        for (const auto& note : bundle.notes) {
            priorNotes.push_back(note);
        }
    }

    result.extracted = false;
    result.notes = std::move(priorNotes);
    if (result.notes.empty()) {
        result.notes.emplace_back("no metadata provider could process this file");
    }
    return result;
}

} // namespace meowsec
