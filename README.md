# SABF: A Lightweight Python-Inspired Scripting Language

SABF is a dynamic, interpreted programming language designed for speed, simplicity, and extensibility. Its syntax and behavior are inspired by Python, but it is built from scratch in C for minimal overhead and easy embedding into systems where performance and control matter.

---

## Features

- **Dynamic typing**: Supports `int`, `float`, `string`, `bytes`, and soon `list`, `dict`, `set`, and `bool`.
- **Python-like syntax**: Operators, function calls, and expressions resemble Python.
- **Expression-based execution**: Evaluates expressions directly in a simple REPL or script mode.
- **Reference-counting memory management**: Lightweight, predictable resource cleanup.
- **Precision-aware floating point**: Comparison logic accounts for float imprecision with relative and absolute tolerance.
- **Custom event loop (upcoming)**: Designed for coroutine-style async execution in a minimal C environment.

---

## How It’s Built

SABF is developed through a collaborative process where Daniel Smilevski defines the behavior, architecture, and feature requirements of the language, and AI models are used as implementation assistants. Daniel directs development by reviewing AI-generated suggestions, validating correctness, and integrating working solutions into the codebase. 

The process is iterative and feedback-driven, where each feature is refined until it passes custom-written test cases. All architectural, performance, and stylistic decisions are ultimately authored and curated by Daniel Smilevski.

---
