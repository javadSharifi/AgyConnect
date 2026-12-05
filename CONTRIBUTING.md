# Contributing to AgyConnect

Thank you for your interest in contributing to **AgyConnect**! Every contribution—whether it is a bug report, documentation fix, translation, or code change—helps make the toolkit better for everyone.

## Ways to Contribute

* **Report Bugs:** Open a [Bug Report](https://github.com/javadSharifi/AgyConnect/issues/new?template=bug_report.yml) with your OS, Python version, and sanitized logs.
* **Suggest Features:** Open a [Feature Request](https://github.com/javadSharifi/AgyConnect/issues/new?template=feature_request.yml) explaining the use case.
* **Improve Documentation:** Fix typos, clarify setup steps, or update translations (`README.md`, `README.fa.md`, `docs/`).
* **Submit Code:** Fix bugs, improve cross-platform support (macOS, Windows, Linux), or add tests.

## Development Setup

AgyConnect requires **Python 3.8+** and bundles its UI dependencies offline inside `core/vendor/`, so no external `pip install` is required to run or test the project.

1. Fork and clone the repository:
   ```bash
   git clone https://github.com/javadSharifi/AgyConnect.git
   cd AgyConnect
   ```
2. Run the interactive Control Center locally:
   ```bash
   python3 core/agy_panel.py
   ```
   Or launch the classic text menu:
   ```bash
   python3 core/agy_panel.py --classic
   ```

## Running Tests

Before opening a Pull Request, run the test suite to verify your changes:

```bash
python3 -m unittest discover -s core -p "test_*.py"
```

## Pull Request Guidelines

1. **Create a focused branch** from `main` (e.g., `fix/windows-launcher` or `feat/clean-ip-retry`).
2. **Keep changes scoped** to one bug fix or feature per PR.
3. **Respect cross-platform compatibility** across macOS, Windows, and Linux (`Start-Mac.command`, `Start-Windows.bat`, `Start-Linux.sh`, and `core/`).
4. **Never commit sensitive data** such as personal proxy configs, subscription URLs, tokens, account snapshots, or local log files (`agy-kit.log`, `healthy_configs.txt`).
5. **Add or update tests** in `core/test_*.py` when changing behavior.
6. Fill out the Pull Request template clearly so reviewers can verify your changes quickly.

## Community

* **Telegram Group:** [Join AgyConnect Community](https://t.me/+oaiLS5lL1bk3OTk0)
* **Code of Conduct:** Please follow our [Code of Conduct](CODE_OF_CONDUCT.md) in all interactions.
