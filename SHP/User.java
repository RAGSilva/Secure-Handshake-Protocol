package SHP;

public class User{
    //Purpose: Represents a user in the system with authentication details.
    //Attributes:
    //userId: String for the user ID (e.g., email address).
    //passwordHash: Hashed password (using SHA-256).
    //salt: Randomly generated salt (128 bits).
    //publicKey: ECC public key (Base64 or Hex).
    //Methods:
    //verifyPassword(inputPassword): Verify the input password against the stored hash.
    //getPublicKey(): Returns the public key.
    
    private String userId;
    private String passwordHash;
    private String salt;
    private String publicKey;
    
    public User(String userId, String passwordHash, String salt, String publicKey){
        this.userId = userId;
        this.passwordHash = passwordHash;
        this.salt = salt;
        this.publicKey = publicKey;
    }
    
    public boolean verifyPassword(String inputPassword){
        return Utils.generateSHA256Hash(inputPassword, this.salt).equals(this.passwordHash);
    }
    
    //Getters and Setters
    
    public String getUserId(){
        return this.userId;
    }
    
    public void setUserId(String userId){
        this.userId = userId;
    }
    
    public String getPasswordHash(){
        return this.passwordHash;
    }
    
    public void setPasswordHash(String passwordHash){
        this.passwordHash = passwordHash;
    }
    
    public String getSalt(){
        return this.salt;
    }
    
    public void setSalt(String salt){
        this.salt = salt;
    }

    public String getPublicKey(){
        //Purpose: Returns the public key.
        //Return: The public key in Base64 or Hex format.
        //TODO: SEE IF STRING OR NOT
        return this.publicKey;
    }
    
    public void setPublicKey(String publicKey){
        this.publicKey = publicKey;
    }
    
    public String toString(){
        return "User: " + this.userId;
    }
    
    public boolean equals(Object obj){
        if(obj instanceof User){
            User other = (User) obj;
            return this.userId.equals(other.userId);
        }
        return false;
    }
    
    public int hashCode(){
        return this.userId.hashCode();
    }
}