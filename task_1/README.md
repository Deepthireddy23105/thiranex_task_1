# Password Strength Analyzer

This task_1 project is a small command-line tool for learning password security basics.

## What it checks

- Password length
- Character complexity
- Character uniqueness and repeated patterns
- Common-password risk
- Optional reuse detection using an SQLite password history database

## How it works

The analyzer assigns a score out of 100 and gives practical suggestions for improvement. When a database is enabled, the tool stores only salted PBKDF2 hashes, not raw passwords, so reuse checks can be performed safely.

## Run it

```bash
python main.py
```

Or analyze a password directly:

```bash
python main.py "MyPassword123!"
```

## Optional history database

```bash
python main.py "MyPassword123!" --db password_history.sqlite3 --user-id alice --remember
```

The first run records the password hash. Later runs with the same `--user-id` will flag reuse.

## Learning notes

- Length matters because long passwords are harder to brute-force.
- Complexity helps, but diversity without length is not enough.
- Uniqueness means avoiding common passwords, repeated chunks, and reused passwords.
- PBKDF2 with a random salt makes stored password hashes much harder to attack than plain text.
