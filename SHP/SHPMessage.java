package SHP;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;

public class SHPMessage {
    private int protocolVersion;
    private int release;
    private int messageType;
    private byte[] payload;

    public SHPMessage(int protocolVersion, int release, int messageType, byte[] payload) {
        this.protocolVersion = protocolVersion;
        this.release = release;
        this.messageType = messageType;
        this.payload = payload;
    }

    public byte[] serialize() {
        ByteBuffer buffer = ByteBuffer.allocate(8 + payload.length);
        buffer.put((byte) protocolVersion);
        buffer.put((byte) release);
        buffer.putShort((short) messageType);
        buffer.putInt(payload.length);
        buffer.put(payload);
        return buffer.array();
    }

    public static SHPMessage deserialize(byte[] data) {
        ByteBuffer buffer = ByteBuffer.wrap(data);
        int protocolVersion = buffer.get();
        int release = buffer.get();
        int messageType = buffer.getShort();
        int payloadLength = buffer.getInt();
        byte[] payload = new byte[payloadLength];
        buffer.get(payload);
        return new SHPMessage(protocolVersion, release, messageType, payload);
    }

    // Getters
    public int getProtocolVersion() {
        return protocolVersion;
    }

    public int getRelease() {
        return release;
    }

    public int getMessageType() {
        return messageType;
    }

    public byte[] getPayload() {
        return payload;
    }


    //Send / Receive

    public void send(DataOutputStream out) throws IOException {
        byte[] data =  this.serialize();
        out.writeInt(data.length);
        out.write(data);
        out.flush();
    }

    public static SHPMessage read(DataInputStream in) throws IOException {
        int length = in.readInt();
        if (length <= 0) {
            throw new IOException("Invalid message length");
        }

        byte[] data = new byte[length];
        in.readFully(data);
        return deserialize(data);
    }
}
