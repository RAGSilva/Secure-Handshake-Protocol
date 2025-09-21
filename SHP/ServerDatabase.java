package SHP;

import java.io.*;
import java.util.HashMap;
import java.util.Map;

public class ServerDatabase {

    private Map<String, User> users;
    private static final String DATABASE_FILE = "userdatabase.txt";

    public ServerDatabase() {
        this.users = new HashMap<>();
        loadUsersFromFile();
    }

    private void loadUsersFromFile() {
        File file = new File(DATABASE_FILE);

        if (file.exists()) {
            try (BufferedReader br = new BufferedReader(new FileReader(file))) {
                String line;
                while ((line = br.readLine()) != null) {
                    if (line.trim().isEmpty()) continue;

                    String[] parts = line.split(":");
                    if (parts.length != 4) {
                        System.err.println("Invalid line format: " + line);
                        continue;
                    }

                    String userId = parts[0].trim();
                    String hashedPassword = parts[1].trim();
                    String salt = parts[2].trim();
                    String publicKey = parts[3].trim();

                    users.put(userId, new User(userId, hashedPassword, salt, publicKey));
                }
            } catch (IOException e) {
                System.err.println("Error reading user database: " + e.getMessage());
            }
        } else {
            try {
                if (file.createNewFile()) {
                    System.out.println("Created new user database file: " + DATABASE_FILE);
                }
            } catch (IOException e) {
                System.err.println("Error creating user database file: " + e.getMessage());
            }
        }
    }

    public void addUser(User user) {
        this.users.put(user.getUserId(), user);

        try (BufferedWriter bw = new BufferedWriter(new FileWriter(DATABASE_FILE, true))) {
            String line = String.format("%s : %s : %s : %s",
                    user.getUserId(),
                    user.getPasswordHash(),
                    user.getSalt(),
                    user.getPublicKey());
            bw.write(line);
            bw.newLine();
        } catch (IOException e) {
            System.err.println("Error writing to user database file: " + e.getMessage());
        }
    }

    public User getUserById(String userId) {
        return this.users.get(userId);
    }

    public boolean verifyClientPublicKey(String userId, String publicKey) {
        User user = this.users.get(userId);
        return user != null && user.getPublicKey().equals(publicKey);
    }

    public Map<String, User> getUsers() {
        return this.users;
    }
}
