# Detailed Project Documentation

## 1. Introduction
Buffer overflow is a memory-safety problem that can occur when input exceeds the intended capacity of a buffer. This project demonstrates detection and prevention concepts in a controlled academic environment.

## 2. Objectives
- Demonstrate buffer layout and overflow concepts.
- Validate user input.
- Prevent excessive input from being copied into a protected buffer.
- Detect changes to simulated security values.
- Demonstrate CALL/RET behavior.
- Generate security alerts.
- Verify the implementation through automated tests.

## 3. System Components
The project contains a Visual Studio/Windows component and an assembly-based demonstration.

### Assembly Component
The recorded execution includes:
- toolchain check
- simulated memory
- frame layout
- validation
- protected copy
- unsafe demonstration
- CALL/RET checking
- alert logging
- interactive menu
- automated test suite

### GUI Component
The GUI accepts input and presents security-related results. It is designed to make the demonstration understandable to the user.

## 4. Protection and Detection
The protected path validates input and prevents data beyond the protected buffer capacity from being copied.

The assembly demonstration uses a simulated canary and return-address values. The recorded results use a mask where:
- bit 0 indicates canary corruption
- bit 1 indicates return-address change

## 5. Test Results
The supplied test record reports:
- **7 tests passed**
- **0 tests failed**

The suite includes normal input, empty input, tab input, a 16-byte boundary case, malicious input in protected mode, malicious input in unsafe mode, and a 100-character input case.

## 6. Evidence
Screenshots are included in the `screenshots` folder. The test record notes that stack addresses can change between runs, so the differences and security results are what matter.

## 7. Team
- **Ariba Ali** — CSEC231102089
- **Eman Fatima** — CEC231102007

## 8. Student Signature
**Ariba Ali**

Typed signature/name for the academic project record.
