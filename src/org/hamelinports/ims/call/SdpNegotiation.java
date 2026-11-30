package org.hamelinports.ims.call;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/** Select common encodings by meaning; dynamic payload numbers belong to the new offer. */
public final class SdpNegotiation {
    private SdpNegotiation() {}
    public static String decodeUtf8(byte[] bytes) throws java.nio.charset.CharacterCodingException {
        if (bytes == null) throw new java.nio.charset.CharacterCodingException();
        return java.nio.charset.StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
                .decode(java.nio.ByteBuffer.wrap(bytes)).toString();
    }
    /** Payload zero disables the telephone-event graph in imsmedia. */
    public static int[] telephoneEvent(String text) {
        if (text == null) return new int[] {0, 0};
        for (Media media : parse(text).media) {
            if (!"audio".equals(media.kind) || "0".equals(media.port)) continue;
            for (String payload : media.payloads) {
                String codec = encoding(media, payload);
                if (!codec.startsWith("telephone-event/")) continue;
                try {
                    int pt = Integer.parseInt(payload);
                    int rate = Integer.parseInt(codec.split("/")[1]);
                    if (pt < 96 || pt > 127) throw new IllegalArgumentException("invalid event format");
                    if (rate != 8000 && rate != 16000) continue;
                    return new int[] {pt, rate};
                } catch (NumberFormatException e) { throw new IllegalArgumentException("invalid event format"); }
            }
        }
        return new int[] {0, 0};
    }
    /** Twelve-key mask; missing fmtp retains the standard DTMF event set. */
    public static int telephoneEventMask(String text) {
        int[] selected = telephoneEvent(text);
        if (selected[0] == 0) return 0;
        for (Media media : parse(text).media) {
            if (!"audio".equals(media.kind) || "0".equals(media.port)) continue;
            String value = media.formats.get(Integer.toString(selected[0]));
            if (value == null) return 0xfff;
            int mask = 0;
            try {
                for (String part : value.split(",", -1)) {
                    if (!part.matches("[0-9]+(-[0-9]+)?")) return 0;
                    String[] range = part.split("-");
                    int first = Integer.parseInt(range[0]);
                    int last = range.length == 1 ? first : Integer.parseInt(range[1]);
                    if (first > last || last > 255) return 0;
                    for (int event = first; event <= Math.min(last, 11); event++) mask |= 1 << event;
                }
                return mask;
            } catch (NumberFormatException e) { return 0; }
        }
        return 0;
    }
    /** Replace offered event attributes with the actual accepted answer metadata. */
    public static String withTelephoneEvent(String text, int pt, int rate, int mask) {
        boolean enabled = pt >= 96 && pt <= 127 && (rate == 8000 || rate == 16000)
                && (mask & 0xfff) != 0;
        StringBuilder out = new StringBuilder();
        Sdp parsed = parse(text);
        for (String line : parsed.session) out.append(line).append("\r\n");
        for (Media media : parsed.media) {
            Set<String> events = new LinkedHashSet<>();
            if ("audio".equals(media.kind)) for (String payload : media.payloads) {
                if (encoding(media, payload).startsWith("telephone-event/")) events.add(payload);
            }
            List<String> payloads = new ArrayList<>(media.payloads);
            payloads.removeAll(events);
            boolean add = "audio".equals(media.kind) && !"0".equals(media.port) && enabled;
            if (add && payloads.contains(Integer.toString(pt))) add = false;
            if (add) payloads.add(Integer.toString(pt));
            out.append("m=").append(media.kind).append(' ').append(media.port).append(' ')
                    .append(media.protocol).append(' ').append(String.join(" ", payloads)).append("\r\n");
            for (String line : media.lines) {
                boolean eventAttribute = false;
                for (String payload : events) if (line.startsWith("a=rtpmap:" + payload + " ")
                        || line.startsWith("a=fmtp:" + payload + " ")) eventAttribute = true;
                if (!eventAttribute) out.append(line).append("\r\n");
            }
            if (add) {
                out.append("a=rtpmap:").append(pt).append(" telephone-event/").append(rate).append("\r\n");
                List<String> accepted = new ArrayList<>();
                for (int event = 0; event < 12; event++) if ((mask & (1 << event)) != 0) accepted.add(Integer.toString(event));
                out.append("a=fmtp:").append(pt).append(' ').append(String.join(",", accepted)).append("\r\n");
            }
        }
        return out.toString();
    }
    private static final class Media {
        String kind, port, protocol;
        final List<String> payloads = new ArrayList<>();
        final List<String> lines = new ArrayList<>();
        final Map<String, String> encodings = new LinkedHashMap<>();
        final Map<String, String> formats = new LinkedHashMap<>();
    }
    private static final class Sdp {
        final List<String> session = new ArrayList<>();
        final List<Media> media = new ArrayList<>();
    }
    private static Sdp parse(String text) {
        Sdp sdp = new Sdp();
        Media current = null;
        for (String line : text.split("\\r?\\n")) {
            if (line.startsWith("m=")) {
                String[] fields = line.substring(2).trim().split("\\s+");
                if (fields.length < 4) throw new IllegalArgumentException("invalid media");
                current = new Media();
                current.kind = fields[0]; current.port = fields[1]; current.protocol = fields[2];
                current.payloads.addAll(Arrays.asList(fields).subList(3, fields.length));
                sdp.media.add(current);
            } else if (current == null) sdp.session.add(line);
            else {
                current.lines.add(line);
                if (line.startsWith("a=rtpmap:") || line.startsWith("a=fmtp:")) {
                    int colon = line.indexOf(':');
                    int space = line.indexOf(' ', colon);
                    if (space < 0) throw new IllegalArgumentException("invalid codec attribute");
                    Map<String, String> target = line.startsWith("a=rtpmap:") ? current.encodings : current.formats;
                    target.put(line.substring(colon + 1, space), line.substring(space + 1).trim());
                }
            }
        }
        if (sdp.media.isEmpty()) throw new IllegalArgumentException("missing media");
        return sdp;
    }
    private static String encoding(Media media, String payload) {
        String encoding = media.encodings.get(payload);
        if (encoding == null) {
            if ("0".equals(payload)) encoding = "PCMU/8000";
            else if ("8".equals(payload)) encoding = "PCMA/8000";
            else return "";
        }
        String normalized = encoding.replaceAll("\\s", "").toLowerCase(Locale.ROOT);
        return normalized.split("/").length == 2 ? normalized + "/1" : normalized;
    }
    private static Map<String, String> parameters(String text) {
        Map<String, String> result = new LinkedHashMap<>();
        if (text == null) return result;
        for (String parameter : text.split(";")) {
            String[] pair = parameter.trim().split("=", 2);
            if (!pair[0].isEmpty()) result.put(pair[0].trim().toLowerCase(Locale.ROOT),
                    pair.length == 2 ? pair[1].replaceAll("\\s", "").toLowerCase(Locale.ROOT) : "");
        }
        return result;
    }
    private static Set<Integer> modes(String value) {
        Set<Integer> modes = new LinkedHashSet<>();
        if (value == null) { for (int mode = 0; mode <= 8; mode++) modes.add(mode); return modes; }
        for (String field : value.split(",")) {
            int mode;
            try { mode = Integer.parseInt(field.trim()); }
            catch (NumberFormatException e) { throw new IllegalArgumentException("invalid mode set"); }
            if (mode < 0 || mode > 8) throw new IllegalArgumentException("invalid mode set");
            modes.add(mode);
        }
        return modes;
    }
    private static String format(Media local, String localPt, Media remote, String remotePt) {
        String name = encoding(local, localPt);
        if (!name.startsWith("amr/") && !name.startsWith("amr-wb/")) {
            String offered = remote.formats.get(remotePt);
            return offered == null ? local.formats.get(localPt) : offered;
        }
        Map<String, String> ours = parameters(local.formats.get(localPt));
        Map<String, String> theirs = parameters(remote.formats.get(remotePt));
        if (!ours.getOrDefault("octet-align", "0").equals(theirs.getOrDefault("octet-align", "0"))) return null;
        // These parameters alter framing and cannot be enabled by a direction-only change.
        for (String key : new String[] {"crc", "robust-sorting", "interleaving"}) {
            if (!ours.getOrDefault(key, "0").equals(theirs.getOrDefault(key, "0"))) return null;
        }
        Set<Integer> common = modes(ours.get("mode-set"));
        common.retainAll(modes(theirs.get("mode-set")));
        if (common.isEmpty()) return null;
        List<String> fields = new ArrayList<>();
        fields.add("octet-align=" + ours.getOrDefault("octet-align", "0"));
        List<String> commonModes = new ArrayList<>();
        for (int mode : common) commonModes.add(Integer.toString(mode));
        fields.add("mode-set=" + String.join(",", commonModes));
        return String.join("; ", fields);
    }
    public static String withAudioCodec(String local, int payload, int rate, String codec, String fmtp) {
        return withAudioCodecAndEvents(local, payload, rate, codec, fmtp, local);
    }
    /** Replaces speech while retaining only telephone-event formats actually negotiated or offered. */
    public static String withAudioCodecAndEvents(String local, int payload, int rate, String codec,
            String fmtp, String offeredEvents) {
        Sdp sdp = parse(local);
        Media events = null;
        if (offeredEvents != null) for (Media media : parse(offeredEvents).media) {
            if ("audio".equals(media.kind)) { events = media; break; }
        }
        StringBuilder result = new StringBuilder();
        for (String line : sdp.session) result.append(line).append("\r\n");
        for (Media media : sdp.media) {
            if (!"audio".equals(media.kind)) {
                result.append("m=").append(media.kind).append(' ').append(media.port).append(' ')
                        .append(media.protocol).append(' ').append(String.join(" ", media.payloads)).append("\r\n");
                for (String line : media.lines) result.append(line).append("\r\n");
                continue;
            }
            Set<String> eventPayloads = new LinkedHashSet<>();
            if (events != null) for (String candidate : events.payloads) {
                if (!candidate.equals(Integer.toString(payload))
                        && encoding(events, candidate).startsWith("telephone-event/")) {
                    if (eventPayloads.isEmpty()) eventPayloads.add(candidate);
                    if (encoding(events, candidate).equals("telephone-event/" + rate + "/1")) {
                        eventPayloads.clear();
                        eventPayloads.add(candidate);
                        break;
                    }
                }
            }
            result.append("m=audio ").append(media.port).append(' ').append(media.protocol).append(' ').append(payload);
            for (String event : eventPayloads) result.append(' ').append(event);
            result.append("\r\n");
            for (String line : media.lines) {
                if (!line.startsWith("a=rtpmap:") && !line.startsWith("a=fmtp:")) result.append(line).append("\r\n");
            }
            result.append("a=rtpmap:").append(payload).append(' ').append(codec).append('/').append(rate).append("\r\n");
            if (fmtp != null && !fmtp.isEmpty()) result.append("a=fmtp:").append(payload).append(' ').append(fmtp).append("\r\n");
            for (String event : eventPayloads) {
                result.append("a=rtpmap:").append(event).append(' ').append(events.encodings.get(event)).append("\r\n");
                String parameters = events.formats.get(event);
                if (parameters != null) result.append("a=fmtp:").append(event).append(' ').append(parameters).append("\r\n");
            }
        }
        return result.toString();
    }
    /** Returns local transport with negotiated payloads in the offer's media order. */
    public static String localTemplate(String localText, String offerText) {
        Sdp local = parse(localText), offer = parse(offerText);
        StringBuilder answer = new StringBuilder();
        for (String line : local.session) answer.append(line).append("\r\n");
        Set<String> seen = new LinkedHashSet<>();
        for (Media offered : offer.media) {
            if (!seen.add(offered.kind)) throw new IllegalArgumentException("duplicate media");
            Media ours = null;
            for (Media candidate : local.media) if (candidate.kind.equals(offered.kind)) ours = candidate;
            if (ours == null || !ours.protocol.equalsIgnoreCase(offered.protocol)) throw new IllegalArgumentException("unsupported media");
            List<String> payloads = new ArrayList<>(), attributes = new ArrayList<>();
            Map<String, String> remapped = new LinkedHashMap<>();
            boolean primary = false;
            for (String remotePt : offered.payloads) {
                for (String localPt : ours.payloads) {
                    String codec = encoding(ours, localPt);
                    if (codec.isEmpty() || !codec.equals(encoding(offered, remotePt))) continue;
                    String fmtp = format(ours, localPt, offered, remotePt);
                    if ((codec.startsWith("amr/") || codec.startsWith("amr-wb/")) && fmtp == null) continue;
                    if (!codec.startsWith("telephone-event/")) {
                        if (primary) break;
                        primary = true;
                    }
                    payloads.add(remotePt);
                    remapped.put(localPt, remotePt);
                    attributes.add("a=rtpmap:" + remotePt + " " + offered.encodings.getOrDefault(remotePt,
                            ours.encodings.getOrDefault(localPt, codec)));
                    if (fmtp != null && !fmtp.isEmpty()) attributes.add("a=fmtp:" + remotePt + " " + fmtp);
                    break;
                }
            }
            if (!primary && !"0".equals(offered.port)) throw new IllegalArgumentException("no common codec");
            if (payloads.isEmpty()) payloads.add(offered.payloads.get(0));
            answer.append("m=").append(ours.kind).append(' ').append("0".equals(offered.port) ? "0" : ours.port)
                    .append(' ').append(ours.protocol).append(' ').append(String.join(" ", payloads)).append("\r\n");
            for (String line : ours.lines) {
                if (line.startsWith("a=rtpmap:") || line.startsWith("a=fmtp:")) continue;
                for (Map.Entry<String, String> payload : remapped.entrySet()) {
                    line = line.replace(":" + payload.getKey() + " ", ":" + payload.getValue() + " ");
                }
                answer.append(line).append("\r\n");
            }
            for (String line : attributes) answer.append(line).append("\r\n");
        }
        return answer.toString();
    }
}
