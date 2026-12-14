# Windows setup

Use the [0.8.2 installation instructions](../INSTALL.md) for the six release files, checksums and VS Code command. Select `code-sentinel-0.8.2-capability.vsix` from [the submission](https://github.com/Shehroz61/CODE-SENTINEL/releases/tag/v0.8.2). The first-party wheel is already inside the VSIX.

## Readiness

Use a trusted local folder, desktop VS Code 1.146 or later and Windows x64 with 64-bit CPython 3.14. Approve setup in one window. Recheck **Tools and AI status** when it finishes. A missing optional scanner limits its own coverage. Keep public advisory lookup off for the offline walkthrough.

If startup fails, check the configured interpreter and scanner paths. Select **Use automatic discovery** to prefer the managed engine. Review [tool setup](user-guide.md#scanner-setup), the [offline archive list](dependencies.md) and [installation limits](../INSTALL.md#two-medium-installation-limits) before repairing an installation.

## Optional tools

Follow [Ollama setup](user-guide.md#set-up-ollama-on-windows) to use an existing local model, authorize startup and test the connection. The [demo](../demo/classroom/README.md) starts with AI off.

## Build from source

Use the [classroom build instructions](../INSTALL.md#build-from-source) in a separate checkout. See [evaluation](evaluation.md#reproduction) for tests.


For the current release use [the 0.8.4 installation instructions](../INSTALL.md).
