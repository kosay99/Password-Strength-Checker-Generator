#!/usr/bin/env python3
"""
Password Strength Checker & Generator
-------------------------------------
Run the GUI :  python password_tool.py
Run the CLI :  python password_tool.py --cli

Only the Python standard library is used (tkinter for the GUI).
Passwords are generated with the `secrets` module (cryptographically secure).
"""

import math
import re
import secrets
import string
import sys

# --------------------------------------------------------------------------- #
#  Core logic (no GUI dependencies)
# --------------------------------------------------------------------------- #

SYMBOLS = "!@#$%^&*()-_=+[]{};:,.<>?/"
AMBIGUOUS = "Il1O0o"

COMMON_PASSWORDS = {
    "password", "123456", "12345678", "123456789", "qwerty", "abc123",
    "111111", "123123", "admin", "letmein", "welcome", "monkey", "dragon",
    "iloveyou", "football", "baseball", "master", "login", "princess",
    "sunshine", "shadow", "superman", "trustno1", "passw0rd", "p@ssw0rd",
    "password1", "qwertyuiop", "1q2w3e4r", "zaq12wsx", "000000", "654321",
    "michael", "jordan", "hello", "freedom", "whatever", "qazwsx", "azerty",
}

KEYBOARD_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"]

LEET_MAP = str.maketrans({"@": "a", "4": "a", "3": "e", "1": "i", "!": "i",
                          "0": "o", "$": "s", "5": "s", "7": "t"})


def pool_size(pw: str) -> int:
    """Size of the character pool the password appears to draw from."""
    size = 0
    if re.search(r"[a-z]", pw):
        size += 26
    if re.search(r"[A-Z]", pw):
        size += 26
    if re.search(r"\d", pw):
        size += 10
    if re.search(r"[^A-Za-z0-9]", pw):
        size += 32
    return size


def has_sequence(pw: str, run: int = 3) -> bool:
    """Detect runs like abc, 321 or keyboard patterns like qwe, asd."""
    low = pw.lower()
    for i in range(len(low) - run + 1):
        chunk = low[i:i + run]
        if chunk.isalnum():
            diffs = {ord(chunk[j + 1]) - ord(chunk[j]) for j in range(run - 1)}
            if diffs == {1} or diffs == {-1}:
                return True
        for row in KEYBOARD_ROWS:
            if chunk in row or chunk[::-1] in row:
                return True
    return False


def has_repeats(pw: str) -> bool:
    return re.search(r"(.)\1{2,}", pw) is not None


def is_common(pw: str) -> bool:
    low = pw.lower()
    if low in COMMON_PASSWORDS:
        return True
    cleaned = low.translate(LEET_MAP).rstrip("0123456789!@#$%^&*.")
    return cleaned in COMMON_PASSWORDS


def format_duration(seconds: float) -> str:
    if seconds < 1:
        return "instantly"
    units = [("second", 60), ("minute", 60), ("hour", 24), ("day", 365),
             ("year", 100), ("century", 1000)]
    value = seconds
    for name, step in units:
        if value < step:
            n = int(value)
            if n == 1:
                return f"1 {name}"
            return f"{n} {'centuries' if name == 'century' else name + 's'}"
        value /= step
    return "millennia"


LEVELS = [
    (28, "Very Weak", "#d32f2f"),
    (36, "Weak", "#f57c00"),
    (60, "Fair", "#fbc02d"),
    (80, "Strong", "#7cb342"),
    (math.inf, "Very Strong", "#2e7d32"),
]


def analyze(pw: str) -> dict:
    """Return score (0-100), label, colour, entropy, crack time and feedback."""
    if not pw:
        return {"score": 0, "label": "—", "color": "#9e9e9e", "entropy": 0.0,
                "crack_time": "—", "feedback": ["Type a password to check it."]}

    feedback = []
    entropy = len(pw) * math.log2(max(pool_size(pw), 1))

    # Penalties for predictable structure
    if is_common(pw):
        entropy = min(entropy, 10)
        feedback.append("This is a very common password — never use it.")
    if has_repeats(pw):
        entropy *= 0.8
        feedback.append("Avoid repeated characters (e.g. 'aaa').")
    if has_sequence(pw):
        entropy *= 0.85
        feedback.append("Avoid sequences like 'abc', '123' or 'qwerty'.")
    if len(set(pw)) < len(pw) * 0.5:
        entropy *= 0.9
        feedback.append("Use more unique characters.")

    # Constructive advice
    if len(pw) < 12:
        feedback.append("Use at least 12 characters (16+ is better).")
    if not re.search(r"[a-z]", pw):
        feedback.append("Add lowercase letters.")
    if not re.search(r"[A-Z]", pw):
        feedback.append("Add uppercase letters.")
    if not re.search(r"\d", pw):
        feedback.append("Add digits.")
    if not re.search(r"[^A-Za-z0-9]", pw):
        feedback.append("Add symbols (e.g. ! @ # $).")

    label, color = next((l, c) for limit, l, c in LEVELS if entropy < limit)
    score = min(100, int(entropy / 100 * 100))
    # Assume an offline attacker making 10 billion guesses per second.
    crack_seconds = (2 ** min(entropy, 200)) / 2 / 1e10

    if not feedback:
        feedback.append("Looks great! Store it in a password manager.")

    return {"score": score, "label": label, "color": color,
            "entropy": round(entropy, 1),
            "crack_time": format_duration(crack_seconds),
            "feedback": feedback}


def generate_password(length=16, lower=True, upper=True, digits=True,
                      symbols=True, avoid_ambiguous=False) -> str:
    """Generate a secure random password with at least one char per chosen set."""
    sets = []
    if lower:
        sets.append(string.ascii_lowercase)
    if upper:
        sets.append(string.ascii_uppercase)
    if digits:
        sets.append(string.digits)
    if symbols:
        sets.append(SYMBOLS)
    if not sets:
        raise ValueError("Select at least one character type.")

    if avoid_ambiguous:
        sets = [("".join(c for c in s if c not in AMBIGUOUS)) for s in sets]
    if length < len(sets):
        raise ValueError(f"Length must be at least {len(sets)}.")

    pool = "".join(sets)
    chars = [secrets.choice(s) for s in sets]                      # guarantee each type
    chars += [secrets.choice(pool) for _ in range(length - len(chars))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


# --------------------------------------------------------------------------- #
#  GUI
# --------------------------------------------------------------------------- #

def run_gui():
    import tkinter as tk
    from tkinter import ttk, messagebox

    root = tk.Tk()
    root.title("Password Strength Checker & Generator")
    root.geometry("560x640")
    root.minsize(520, 600)

    style = ttk.Style(root)
    if "clam" in style.theme_names():
        style.theme_use("clam")
    style.configure("Strength.Horizontal.TProgressbar", thickness=14)

    main = ttk.Frame(root, padding=16)
    main.pack(fill="both", expand=True)

    # ---------------- Checker ---------------- #
    checker = ttk.LabelFrame(main, text=" Strength Checker ", padding=12)
    checker.pack(fill="x")

    pw_var = tk.StringVar()
    entry_row = ttk.Frame(checker)
    entry_row.pack(fill="x")
    entry = ttk.Entry(entry_row, textvariable=pw_var, show="•", font=("Consolas", 12))
    entry.pack(side="left", fill="x", expand=True)

    show_var = tk.BooleanVar(value=False)

    def toggle_show():
        entry.config(show="" if show_var.get() else "•")

    ttk.Checkbutton(entry_row, text="Show", variable=show_var,
                    command=toggle_show).pack(side="left", padx=(8, 0))

    bar = ttk.Progressbar(checker, style="Strength.Horizontal.TProgressbar",
                          maximum=100, length=300)
    bar.pack(fill="x", pady=(12, 4))

    label_var = tk.StringVar(value="—")
    label_widget = tk.Label(checker, textvariable=label_var,
                            font=("Segoe UI", 13, "bold"), anchor="w")
    label_widget.pack(fill="x")

    stats_var = tk.StringVar()
    ttk.Label(checker, textvariable=stats_var, foreground="#555").pack(fill="x")

    feedback_var = tk.StringVar()
    ttk.Label(checker, textvariable=feedback_var, wraplength=480,
              justify="left").pack(fill="x", pady=(8, 0))

    def update_check(*_):
        r = analyze(pw_var.get())
        bar["value"] = r["score"]
        style.configure("Strength.Horizontal.TProgressbar",
                        background=r["color"])
        label_var.set(r["label"])
        label_widget.config(fg=r["color"])
        if pw_var.get():
            stats_var.set(f"Length: {len(pw_var.get())}   |   "
                          f"Entropy: {r['entropy']} bits   |   "
                          f"Crack time: ~{r['crack_time']}")
        else:
            stats_var.set("")
        feedback_var.set("\n".join(f"• {f}" for f in r["feedback"]))

    pw_var.trace_add("write", update_check)

    # ---------------- Generator ---------------- #
    gen = ttk.LabelFrame(main, text=" Password Generator ", padding=12)
    gen.pack(fill="x", pady=(16, 0))

    length_var = tk.IntVar(value=16)
    len_row = ttk.Frame(gen)
    len_row.pack(fill="x")
    ttk.Label(len_row, text="Length:").pack(side="left")
    len_value = ttk.Label(len_row, text="16", width=3)
    len_value.pack(side="right")

    def on_len(v):
        length_var.set(int(float(v)))
        len_value.config(text=str(length_var.get()))

    ttk.Scale(len_row, from_=8, to=64, orient="horizontal", value=16,
              command=on_len).pack(side="left", fill="x", expand=True, padx=8)

    opts = {
        "lower": tk.BooleanVar(value=True),
        "upper": tk.BooleanVar(value=True),
        "digits": tk.BooleanVar(value=True),
        "symbols": tk.BooleanVar(value=True),
        "avoid_ambiguous": tk.BooleanVar(value=False),
    }
    opt_frame = ttk.Frame(gen)
    opt_frame.pack(fill="x", pady=8)
    labels = [("lower", "a-z"), ("upper", "A-Z"), ("digits", "0-9"),
              ("symbols", "Symbols"), ("avoid_ambiguous", "No look-alikes (Il1O0)")]
    for i, (key, text) in enumerate(labels):
        ttk.Checkbutton(opt_frame, text=text, variable=opts[key]).grid(
            row=i // 3, column=i % 3, sticky="w", padx=(0, 14), pady=2)

    out_var = tk.StringVar()
    out = ttk.Entry(gen, textvariable=out_var, font=("Consolas", 12),
                    state="readonly")
    out.pack(fill="x", pady=(4, 8))

    def do_generate():
        try:
            out_var.set(generate_password(
                length_var.get(), **{k: v.get() for k, v in opts.items()}))
        except ValueError as e:
            messagebox.showwarning("Cannot generate", str(e))

    def do_copy():
        if out_var.get():
            root.clipboard_clear()
            root.clipboard_append(out_var.get())
            status_var.set("Copied to clipboard.")
            root.after(2500, lambda: status_var.set(""))

    def do_check():
        if out_var.get():
            pw_var.set(out_var.get())

    btns = ttk.Frame(gen)
    btns.pack(fill="x")
    ttk.Button(btns, text="Generate", command=do_generate).pack(side="left")
    ttk.Button(btns, text="Copy", command=do_copy).pack(side="left", padx=6)
    ttk.Button(btns, text="Check it ↑", command=do_check).pack(side="left")

    status_var = tk.StringVar()
    ttk.Label(main, textvariable=status_var, foreground="#2e7d32").pack(
        anchor="w", pady=(10, 0))

    update_check()
    do_generate()
    entry.focus()
    root.mainloop()


# --------------------------------------------------------------------------- #
#  CLI fallback
# --------------------------------------------------------------------------- #

def run_cli():
    import getpass

    print("=== Password Strength Checker & Generator ===")
    while True:
        print("\n1) Check a password\n2) Generate a password\n3) Quit")
        choice = input("> ").strip()
        if choice == "1":
            r = analyze(getpass.getpass("Password (hidden): "))
            print(f"\nStrength : {r['label']} ({r['score']}/100)")
            print(f"Entropy  : {r['entropy']} bits")
            print(f"Crack    : ~{r['crack_time']}")
            for f in r["feedback"]:
                print(f"  - {f}")
        elif choice == "2":
            try:
                n = int(input("Length [16]: ") or 16)
                amb = input("Avoid look-alike chars (Il1O0)? [y/N]: ").lower() == "y"
                pw = generate_password(n, avoid_ambiguous=amb)
                print(f"\n{pw}\nStrength: {analyze(pw)['label']}")
            except ValueError as e:
                print("Error:", e)
        elif choice == "3":
            break


if __name__ == "__main__":
    if "--cli" in sys.argv:
        run_cli()
    else:
        try:
            run_gui()
        except ImportError:
            print("tkinter not available — falling back to CLI mode.\n")
            run_cli()
