import java.io.*;
import java.util.*;

/**
 * PasswordChecker.java
 *
 * Reads a list of passwords (one per line) and a list of known common/breached
 * passwords, then checks each password for basic composition rules:
 *   - length
 *   - contains uppercase letter
 *   - contains lowercase letter
 *   - contains digit
 *   - contains special character
 *   - whether it matches a known common/breached password (case-insensitive)
 *
 * Writes the results to results.csv, which the Python script then analyzes
 * (entropy calculation, statistics, strength scoring, chart).
 *
 * Usage:
 *   javac PasswordChecker.java
 *   java PasswordChecker sample_passwords.txt common_passwords.txt results.csv
 *
 * If no arguments are given, it falls back to the default file names below.
 */
public class PasswordChecker {

    public static void main(String[] args) {
        String passwordsFile = args.length > 0 ? args[0] : "sample_passwords.txt";
        String commonFile    = args.length > 1 ? args[1] : "common_passwords.txt";
        String outputFile    = args.length > 2 ? args[2] : "results.csv";

        Set<String> commonPasswords = loadCommonPasswords(commonFile);
        if (commonPasswords == null) {
            System.err.println("Could not read common password list: " + commonFile);
            return;
        }

        List<String> passwords = loadPasswords(passwordsFile);
        if (passwords == null) {
            System.err.println("Could not read password list: " + passwordsFile);
            return;
        }

        try (PrintWriter out = new PrintWriter(new FileWriter(outputFile))) {
            out.println("password,length,has_upper,has_lower,has_digit,has_special,is_common");
            for (String pw : passwords) {
                if (pw.isEmpty()) continue;
                int length = pw.length();
                boolean hasUpper = containsUpper(pw);
                boolean hasLower = containsLower(pw);
                boolean hasDigit = containsDigit(pw);
                boolean hasSpecial = containsSpecial(pw);
                boolean isCommon = commonPasswords.contains(pw.toLowerCase());

                out.println(escapeCsv(pw) + "," + length + "," +
                        boolToInt(hasUpper) + "," + boolToInt(hasLower) + "," +
                        boolToInt(hasDigit) + "," + boolToInt(hasSpecial) + "," +
                        boolToInt(isCommon));
            }
            System.out.println("Checked " + passwords.size() + " passwords.");
            System.out.println("Results written to " + outputFile);
        } catch (IOException e) {
            System.err.println("Error writing output file: " + e.getMessage());
        }
    }

    private static Set<String> loadCommonPasswords(String path) {
        Set<String> set = new HashSet<>();
        try (BufferedReader reader = new BufferedReader(new FileReader(path))) {
            String line;
            while ((line = reader.readLine()) != null) {
                line = line.trim();
                if (!line.isEmpty()) {
                    set.add(line.toLowerCase());
                }
            }
        } catch (IOException e) {
            return null;
        }
        return set;
    }

    private static List<String> loadPasswords(String path) {
        List<String> list = new ArrayList<>();
        try (BufferedReader reader = new BufferedReader(new FileReader(path))) {
            String line;
            while ((line = reader.readLine()) != null) {
                line = line.trim();
                if (!line.isEmpty()) {
                    list.add(line);
                }
            }
        } catch (IOException e) {
            return null;
        }
        return list;
    }

    private static boolean containsUpper(String s) {
        for (char c : s.toCharArray()) if (Character.isUpperCase(c)) return true;
        return false;
    }

    private static boolean containsLower(String s) {
        for (char c : s.toCharArray()) if (Character.isLowerCase(c)) return true;
        return false;
    }

    private static boolean containsDigit(String s) {
        for (char c : s.toCharArray()) if (Character.isDigit(c)) return true;
        return false;
    }

    private static boolean containsSpecial(String s) {
        for (char c : s.toCharArray()) {
            if (!Character.isLetterOrDigit(c)) return true;
        }
        return false;
    }

    private static int boolToInt(boolean b) {
        return b ? 1 : 0;
    }

    /** Wraps a field in quotes if it contains a comma, so the CSV stays valid. */
    private static String escapeCsv(String field) {
        if (field.contains(",") || field.contains("\"")) {
            return "\"" + field.replace("\"", "\"\"") + "\"";
        }
        return field;
    }
}
