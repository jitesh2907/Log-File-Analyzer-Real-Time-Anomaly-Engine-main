#pragma once

#include "log_engine/pipeline.hpp"

#include <cstdint>
#include <string>

namespace log_engine {

/**
 * @brief Lightweight embedded HTTP/1.1 + Web UI server for exploring:
 *  - Drain canonical templates & Brand-New Error Signatures
 *  - Compressed Roaring Bitmap inverted index queries (e.g. level:ERROR AND service:checkout)
 *  - Tail-Based Incident Blackbox Snapshots & redacted pre-crash context logs
 *  - 1-click Distributed Trace & Session Reconstruction timelines (trace_id)
 */
class WebUiServer {
public:
    explicit WebUiServer(const PipelineResult& result, const std::string& log_file_path);

    /**
     * @brief Start blocking HTTP server on `127.0.0.1:port`.
     */
    void serve(std::uint16_t port = 8080);

    [[nodiscard]] std::string handle_http_request(const std::string& raw_request) const;

private:
    const PipelineResult& result_;
    std::string log_file_path_;
};

}  // namespace log_engine
