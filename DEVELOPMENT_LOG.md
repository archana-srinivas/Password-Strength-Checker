# AI-Assisted Development Log


## Process

1. **Scoping**:  I wanted a project that included a list of target skills (AI-assisted coding, Python, Java, quantitative analysis, problem-solving) so I choose the password strength/breach checker and provided that to Claude.

2. **Architecture decision**: Claude proposed splitting the pipeline into a
   Java component (password composition checks) and a Python component
   (statistical analysis), which maps the two required languages onto
   distinct, defensible responsibilities instead of writing the same logic
   twice.

3. **Generation**: Claude wrote the initial versions of `PasswordChecker.java`
   and `analyze_passwords.py`, including:
   - The entropy formula (`length * log2(character pool size)`), which
     Claude explained is the standard first-pass estimate used in password
     strength meters
   - The CSV handoff format between the two languages
   - The common-password list and sample test passwords

4. **Verification**: Because the sandbox used to build this only had a Java
   *runtime* (no `javac`), Claude could not compile the Java file directly.
   To verify the pipeline logic end-to-end anyway, Claude wrote an
   equivalent short Python snippet implementing the same checks as the Java
   file, ran it to produce a sample `results.csv`, and used that to test
   `analyze_passwords.py`. I ran
   `PasswordChecker.java` with `java` to confirm it behaves
   identically

5. **My own review**: 
   - Compile and ran `PasswordChecker.java` and compare
     its `results.csv` output against the one Claude generated via the
     Python stand-in, to confirm the Java logic matches
   - Read through both files line-by-line
