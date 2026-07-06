# FileProtectionUtility

A simple Python project that converts file content into a protected format and restores it later when the correct password is supplied.

## Features

- Protect any file with a password.
- Restore protected files back to their original content.
- Detect wrong passwords or modified protected files.
- Inspect protected file metadata.
- Uses only the Python standard library for the main utility.

## Requirements

- Python 3.10 or newer

## Usage

Protect a file:

```bash
python file_protection_utility.py protect input.txt protected.fpu --password my-password
```

Restore a file:

```bash
python file_protection_utility.py restore protected.fpu restored.txt --password my-password
```

Inspect a protected file:

```bash
python file_protection_utility.py inspect protected.fpu
```

If `--password` is not provided, the program asks for the password securely.

## Example

```bash
echo "Confidential content" > sample.txt
python file_protection_utility.py protect sample.txt sample.fpu --password demo123
python file_protection_utility.py restore sample.fpu restored.txt --password demo123
```

## Testing

Install pytest if needed:

```bash
python -m pip install pytest
```

Run tests:

```bash
python -m pytest
```

## Note

This project is built for learning file protection, password verification, integrity checking, and controlled access concepts.
