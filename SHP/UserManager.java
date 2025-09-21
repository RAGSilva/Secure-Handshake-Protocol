package SHP;

import java.util.Map;

public class UserManager {

    private ServerDatabase database;

    public UserManager(ServerDatabase database) {
        this.database = database;
    }

    public void addUser(String userId, String password, String publicKey) {
        String salt = Utils.generateSalt();
        String hashedPassword =Utils.hashPassword(password, salt);
        User user = new User(userId, hashedPassword, salt, publicKey);
        database.addUser(user);
        System.out.println("User added successfully: " + userId);
    }

    public void removeUser(String userId) {
        if (database.getUserById(userId) != null) {
            database.getUsers().remove(userId);
            System.out.println("User removed successfully: " + userId);
        } else {
            System.out.println("User not found: " + userId);
        }
    }

    public void getUser(String userId) {
        User user = database.getUserById(userId);
        if (user != null) {
            System.out.println("User details:");
            System.out.println("ID: " + user.getUserId());
            System.out.println("Salt: " + user.getSalt());
            System.out.println("Public Key: " + user.getPublicKey());
        } else {
            System.out.println("User not found: " + userId);
        }
    }

    public void listUsers() {
        Map<String, User> users = database.getUsers();
        if (users.isEmpty()) {
            System.out.println("No users found.");
        } else {
            System.out.println("User List:");
            users.forEach((userId, user) -> {
                System.out.println("- " + userId);
            });
        }
    }

    public static void main(String[] args) {
        ServerDatabase database = new ServerDatabase();
        UserManager userManager = new UserManager(database);

        if (args.length < 1) {
            System.out.println("Usage: java SHP.UserManager <command> [parameters]");
            System.out.println("Commands:");
            System.out.println("  add <userId> <password> <publicKey>");
            System.out.println("  remove <userId>");
            System.out.println("  get <userId>");
            System.out.println("  list");
            return;
        }

        String command = args[0].toLowerCase();

        switch (command) {
            case "add":
                if (args.length != 4) {
                    System.out.println("Usage: add <userId> <password> <publicKey>");
                } else {
                    String userId = args[1];
                    String password = args[2];
                    String publicKey = args[3];
                    userManager.addUser(userId, password, publicKey);
                }
                break;

            case "remove":
                if (args.length != 2) {
                    System.out.println("Usage: remove <userId>");
                } else {
                    String userId = args[1];
                    userManager.removeUser(userId);
                }
                break;

            case "get":
                if (args.length != 2) {
                    System.out.println("Usage: get <userId>");
                } else {
                    String userId = args[1];
                    userManager.getUser(userId);
                }
                break;

            case "list":
                if (args.length != 1) {
                    System.out.println("Usage: list");
                } else {
                    userManager.listUsers();
                }
                break;

            default:
                System.out.println("Unknown command: " + command);
                System.out.println("Available commands: add, remove, get, list");
                break;
        }
    }
}
