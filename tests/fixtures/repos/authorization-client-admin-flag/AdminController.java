import java.util.Map;

public final class AdminController {
    public String export(Map<String, String> form) {
        boolean admin = Boolean.parseBoolean(form.get("admin"));
        if (!admin) {
            throw new SecurityException("admin access required");
        }
        return exportAllAccounts();
    }

    private String exportAllAccounts() {
        return "account export";
    }
}
