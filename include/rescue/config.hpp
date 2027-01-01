#pragma once

#include "rescue/types.hpp"

#include <iosfwd>
#include <string>

namespace rescue {

struct ConfigError {
    std::size_t line{0};
    std::string message;
};

std::string defaultConfigText();
bool parseConfig(std::istream& input, Options& options, ConfigError& error);
bool loadConfigFile(const std::string& path, Options& options, ConfigError& error);
bool validateOptions(const Options& options, std::string& error);

} // namespace rescue
