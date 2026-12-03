# Password Strength Checker & Generator

A small Python app (standard library only) that rates how strong a password is and generates secure random passwords.

## Features
- **Checker**: live strength rating, entropy estimate, rough crack time, and tips. Penalizes common passwords, repeats and sequences (`abc`, `123`, `qwerty`).
- **Generator**: uses Python's `secrets` module; choose length (8-64), character types, and avoid look-alike characters (`I l 1 O 0 o`).
- **GUI** (tkinter) and **CLI** modes.

## Requirements
- Python 3.8+ (tkinter is included with most Python installs)

## Usage
```bash
python password_tool.py          # GUI
python password_tool.py --cli    # terminal menu
```

## Note
Strength ratings are heuristic estimates. Long, random passwords kept in a password manager are the safest choice.
