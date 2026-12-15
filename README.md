# Password-Strength-Checker
A Java + Python pipeline that checks password strength: Java validates composition and flags known/breached passwords, while Python calculates Shannon entropy and statistics to score and categorize each password's strength.

## What it does

- **Java (`PasswordChecker.java`)** reads a list of passwords and a list of
  known common/breached passwords, checks each password's composition
  (length, uppercase, lowercase, digits, special characters, and whether it
  matches a known weak password), and writes the results to `results.csv`.
- **Python (`analyze_passwords.py`)** reads that CSV and does the
  quantitative analysis:
  - Estimates each password's **Shannon entropy** in bits, based on the
    character-set size it draws from
  - Classifies each password into a strength category (Very Weak → Very
    Strong)
  - Computes aggregate statistics (mean/median entropy, % weak, % breached)
  - Generates a bar chart (`password_strength_chart.png`) and a text report
    (`password_report.txt`)
    

## Setup & build

Requires a JDK (for `javac`) and Python 3.

\`\`\`bash
# 1. Compile the Java checker
javac PasswordChecker.java

# 2. Run it against the sample passwords
java PasswordChecker sample_passwords.txt common_passwords.txt results.csv

# 3. Analyze the results in Python
python3 analyze_passwords.py results.csv
\`\`\`

(Optional) Install matplotlib to get the chart output:
\`\`\`bash
pip install matplotlib
\`\`\`

## Files

| File | Purpose |
|---|---|
| `PasswordChecker.java` | Checks password composition and common-password matches |
| `analyze_passwords.py` | Entropy calculation, statistics, strength categorization, chart |
| `common_passwords.txt` | Small sample list of known weak/breached passwords |
| `sample_passwords.txt` | Example passwords to test the pipeline with |
| `results.csv` | Output of the Java step (input to the Python step) |
| `password_report.txt` | Final text report (generated) |
| `password_strength_chart.png` | Strength distribution chart (generated) |
| `DEVELOPMENT_LOG.md` | How this project was built with AI-assisted coding |
