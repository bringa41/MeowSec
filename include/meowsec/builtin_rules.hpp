// Interface of the built-in explainable heuristic rule set.
#pragma once

#include "meowsec/threat_detector.hpp"

#include <string>
#include <vector>

namespace meowsec {

// Shannon entropy of a buffer (0.0 - 8.0 bits per byte).
[[nodiscard]] double computeEntropy(const std::string& data);

// Evaluates all built-in rules and returns explainable findings.
[[nodiscard]] std::vector<Finding> evaluateBuiltinRules(const DetectionInput& input);

} 
