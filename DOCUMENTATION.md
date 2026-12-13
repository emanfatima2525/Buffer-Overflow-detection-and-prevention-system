# Project Documentation

## 1. Introduction
Buffer overflow is a memory-safety problem in which input can exceed the intended capacity of a buffer. This project demonstrates how validation and protected copying can prevent an overflow while also providing a controlled unsafe demonstration for educational analysis.

## 2. Objectives
- Demonstrate buffer layout and overflow concepts.
- Validate user input before copying.
- Protect a fixed-size buffer from excessive input.
- Detect changes to simulated security values such as a canary and return address.
- Provide understandable security/risk results.
- Verify behavior through automated tests.

## 3. Assembly Component
The MASM component contains the step-by-step simulation and test suite. The recorded results include:
- simulated memory/frame layout,
- validation,
- protected copy,
- unsafe demonstration,
- CALL/RET checking,
- alert logging,
- interactive testing,
- automated testing.

## 4. GUI Component
The Windows GUI component accepts user input and analyzes it through `SecurityEngine`. It reports input length, buffer capacity, risk level, security mode, and the resulting security status.

The security engine defines a 16-byte buffer and a maximum allowed input of 99 characters. Input exceeding the protected capacity is reported as an overflow in protected mode and as a controlled simulation in unsafe demo mode.

## 5. Protection Logic
The protected path validates input before storing it. Inputs that are too long for the protected buffer are rejected instead of being copied into the protected buffer.

The assembly test suite additionally uses a canary and return-address comparison to identify simulated frame corruption.

## 6. Testing Results
The supplied test record reports **7 passed and 0 failed** automated tests, covering normal input, empty input, tab input, a boundary case, malicious input in protected mode, malicious input in unsafe mode, and overly long input.

## 7. Evidence
The `screenshots/` folder contains the supplied step-by-step screenshots from the project runs.

## 8. Team
- Ariba Ali — CSEC231102089
- Eman Fatima — CEC231102007

## 9. Student Signature
**Ariba Ali**

Typed signature for the GitHub project record.
