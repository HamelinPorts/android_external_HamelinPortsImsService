package org.hamelinports.ims.call;

/** SDP direction transformations preserve all negotiated transport and codec attributes. */
public final class DirectionSdp {
    private DirectionSdp() {}
    public static int reverse(int direction) {
        return ((direction & 1) << 1) | ((direction & 2) >> 1);
    }
    public static String attribute(int direction) {
        switch (direction) {
            case 0: return "inactive";
            case 1: return "sendonly";
            case 2: return "recvonly";
            case 3: return "sendrecv";
            default: throw new IllegalArgumentException("invalid direction");
        }
    }
    private static int parse(String line) {
        switch (line) {
            case "a=inactive": return 0;
            case "a=sendonly": return 1;
            case "a=recvonly": return 2;
            case "a=sendrecv": return 3;
            default: return -1;
        }
    }
    public static int audioDirection(String sdp) {
        return mediaDirection(sdp, "audio");
    }
    public static int mediaDirection(String sdp, String type) {
        int session = 3, media = -1;
        String sessionConnection = null, mediaConnection = null;
        boolean inMedia = false, audio = false, foundAudio = false, sessionDirection = false;
        for (String line : sdp.split("\\r?\\n")) {
            if (line.startsWith("m=")) {
                if (audio) break;
                String[] fields = line.split(" +");
                if (fields.length < 4) throw new IllegalArgumentException("invalid media");
                int port;
                try { port = Integer.parseInt(fields[1]); }
                catch (NumberFormatException e) { throw new IllegalArgumentException("invalid port"); }
                if (port < 0 || port > 65535) throw new IllegalArgumentException("invalid port");
                inMedia = true;
                audio = line.startsWith("m=" + type + " ");
                if (audio) foundAudio = true;
                if (audio && port == 0) return 0;
            }
            int d = parse(line);
            if (line.startsWith("c=")) {
                String[] fields = line.trim().split("\\s+");
                if (fields.length != 3) throw new IllegalArgumentException("invalid connection");
                if (!inMedia) sessionConnection = fields[2];
                else if (audio) mediaConnection = fields[2];
            }
            if (d >= 0) {
                if (!inMedia) {
                    if (sessionDirection) throw new IllegalArgumentException("duplicate direction");
                    sessionDirection = true;
                    session = d;
                }
                else if (audio) {
                    if (media >= 0) throw new IllegalArgumentException("duplicate direction");
                    media = d;
                }
            }
        }
        if (!foundAudio) throw new IllegalArgumentException("missing audio");
        if ("0.0.0.0".equals(mediaConnection == null ? sessionConnection : mediaConnection)) return 0;
        return media >= 0 ? media : session;
    }
    public static String withDirection(String sdp, int direction, long version) {
        StringBuilder out = new StringBuilder();
        boolean inMedia = false, audio = false, rejected = false;
        int mediaDirection = 3;
        int sessionDirection = 3;
        for (String line : sdp.split("\\r?\\n")) {
            if (line.startsWith("o=")) {
                String[] fields = line.split(" +");
                if (fields.length != 6) throw new IllegalArgumentException("invalid origin");
                fields[2] = Long.toString(version);
                line = String.join(" ", fields);
            }
            int parsedDirection = parse(line);
            if (parsedDirection >= 0) {
                if (inMedia) mediaDirection = parsedDirection;
                else sessionDirection = parsedDirection;
                continue;
            }
            if (line.startsWith("m=")) {
                if (inMedia) out.append("a=").append(attribute(rejected ? 0
                        : audio ? direction : direction & mediaDirection)).append("\r\n");
                inMedia = true;
                audio = line.startsWith("m=audio ");
                rejected = line.split(" +")[1].equals("0");
                mediaDirection = sessionDirection;
            }
            out.append(line).append("\r\n");
        }
        if (!inMedia) throw new IllegalArgumentException("missing media");
        out.append("a=").append(attribute(rejected ? 0
                : audio ? direction : direction & mediaDirection)).append("\r\n");
        return out.toString();
    }
    public static String remoteVideoDirection(String answer, String local, String offer, boolean held) {
        if (!answer.contains("m=video ")) return answer;
        int effective = held ? 0 : mediaDirection(local, "video") & reverse(mediaDirection(offer, "video"));
        StringBuilder out = new StringBuilder();
        boolean video = false;
        for (String line : answer.split("\\r?\\n")) {
            if (line.startsWith("m=")) video = line.startsWith("m=video ");
            if (video && parse(line) >= 0) line = "a=" + attribute(effective);
            out.append(line).append("\r\n");
        }
        return out.toString();
    }
}
