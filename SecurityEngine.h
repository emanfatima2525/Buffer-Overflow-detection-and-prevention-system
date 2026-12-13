
#pragma once

#include <string>
#include <array>
#include <algorithm>

namespace SecurityEngine
{
    const int BUFFER_SIZE = 16;
    const int MAX_ALLOWED_INPUT = 99;

    enum class Status
    {
        STATUS_SAFE,
        STATUS_EMPTY,
        STATUS_INVALID,
        STATUS_OVERFLOW,
        STATUS_REJECTED,
        STATUS_DEMO
    };

    struct AnalysisResult
    {
        Status status;
        int inputLength;
        int bufferCapacity;
        int riskLevel;
        std::string message;
    };

    inline AnalysisResult analyze(
        const std::string& input,
        bool protectedMode)
    {
        AnalysisResult result{};

        result.inputLength = static_cast<int>(input.length());
        result.bufferCapacity = BUFFER_SIZE - 1;
        result.riskLevel = 0;

        if (input.empty())
        {
            result.status = Status::STATUS_EMPTY;
            result.message = "Input is empty.";
            return result;
        }

        if (input.find('\t') != std::string::npos)
        {
            result.status = Status::STATUS_INVALID;
            result.message = "Tab character detected.";
            return result;
        }

        if (input.length() > MAX_ALLOWED_INPUT)
        {
            result.status = Status::STATUS_REJECTED;
            result.riskLevel = 3;
            result.message = "Input exceeds maximum limit.";
            return result;
        }

        if (input.length() > BUFFER_SIZE - 1)
        {
            result.riskLevel = 3;

            if (protectedMode)
            {
                result.status = Status::STATUS_OVERFLOW;
                result.message = "Overflow detected. Unsafe input blocked.";
            }
            else
            {
                result.status = Status::STATUS_DEMO;
                result.message = "Overflow attempt simulated safely. No memory overwrite performed.";
            }

            return result;
        }

        std::array<char, BUFFER_SIZE> safeBuffer{};

        std::copy(input.begin(), input.end(), safeBuffer.begin());

        result.status = Status::STATUS_SAFE;
        result.riskLevel = 0;
        result.message = "Input validated and safely stored.";

        return result;
    }
}
