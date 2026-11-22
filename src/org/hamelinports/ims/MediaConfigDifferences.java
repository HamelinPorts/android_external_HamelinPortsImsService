package org.hamelinports.ims;

import android.telephony.imsmedia.AmrParams;
import android.telephony.imsmedia.AudioConfig;
import android.telephony.imsmedia.EvsParams;
import android.telephony.imsmedia.RtcpConfig;
import android.telephony.imsmedia.RtpConfig;
import android.telephony.imsmedia.VideoConfig;

import java.util.Objects;

/** Reports SDK field names only; configuration values must never reach logs. */
final class MediaConfigDifferences {
    private final StringBuilder fields = new StringBuilder();

    private void compare(String name, Object expected, Object actual) {
        if (Objects.equals(expected, actual)) return;
        if (fields.length() != 0) fields.append(',');
        fields.append(name);
    }

    private void rtp(RtpConfig expected, RtpConfig actual) {
        compare("mediaType", expected.getMediaType(), actual.getMediaType());
        compare("mediaDirection", expected.getMediaDirection(), actual.getMediaDirection());
        compare("accessNetwork", expected.getAccessNetwork(), actual.getAccessNetwork());
        compare("remoteRtpAddress", expected.getRemoteRtpAddress(), actual.getRemoteRtpAddress());
        compare("dscp", expected.getDscp(), actual.getDscp());
        compare("rxPayloadTypeNumber", expected.getRxPayloadTypeNumber(), actual.getRxPayloadTypeNumber());
        compare("txPayloadTypeNumber", expected.getTxPayloadTypeNumber(), actual.getTxPayloadTypeNumber());
        compare("samplingRateKHz", expected.getSamplingRateKHz(), actual.getSamplingRateKHz());
        compare("rtpContextParams", expected.getRtpContextParams(), actual.getRtpContextParams());
        compare("anbrMode", expected.getAnbrMode(), actual.getAnbrMode());
        RtcpConfig left = expected.getRtcpConfig(), right = actual.getRtcpConfig();
        if (left == null || right == null) { compare("rtcpConfig", left, right); return; }
        compare("rtcpConfig.canonicalName", left.getCanonicalName(), right.getCanonicalName());
        compare("rtcpConfig.transmitPort", left.getTransmitPort(), right.getTransmitPort());
        compare("rtcpConfig.intervalSec", left.getIntervalSec(), right.getIntervalSec());
        compare("rtcpConfig.rtcpXrBlockTypes", left.getRtcpXrBlockTypes(), right.getRtcpXrBlockTypes());
    }

    static String between(AudioConfig expected, AudioConfig actual) {
        if (actual == null) return "config";
        MediaConfigDifferences diff = new MediaConfigDifferences();
        diff.rtp(expected, actual);
        diff.compare("ptimeMillis", expected.getPtimeMillis(), actual.getPtimeMillis());
        diff.compare("maxPtimeMillis", expected.getMaxPtimeMillis(), actual.getMaxPtimeMillis());
        diff.compare("dtxEnabled", expected.getDtxEnabled(), actual.getDtxEnabled());
        diff.compare("codecType", expected.getCodecType(), actual.getCodecType());
        diff.compare("txDtmfPayloadTypeNumber", expected.getTxDtmfPayloadTypeNumber(), actual.getTxDtmfPayloadTypeNumber());
        diff.compare("rxDtmfPayloadTypeNumber", expected.getRxDtmfPayloadTypeNumber(), actual.getRxDtmfPayloadTypeNumber());
        diff.compare("dtmfSamplingRateKHz", expected.getDtmfSamplingRateKHz(), actual.getDtmfSamplingRateKHz());
        AmrParams left = expected.getAmrParams(), right = actual.getAmrParams();
        if (left == null || right == null) diff.compare("amrParams", left, right);
        else {
            diff.compare("amrParams.amrMode", left.getAmrMode(), right.getAmrMode());
            diff.compare("amrParams.octetAligned", left.getOctetAligned(), right.getOctetAligned());
            diff.compare("amrParams.maxRedundancyMillis", left.getMaxRedundancyMillis(), right.getMaxRedundancyMillis());
        }
        EvsParams evsLeft = expected.getEvsParams(), evsRight = actual.getEvsParams();
        if (evsLeft == null || evsRight == null) diff.compare("evsParams", evsLeft, evsRight);
        else {
            diff.compare("evsParams.evsBandwidth", evsLeft.getEvsBandwidth(), evsRight.getEvsBandwidth());
            diff.compare("evsParams.evsMode", evsLeft.getEvsMode(), evsRight.getEvsMode());
            diff.compare("evsParams.channelAwareMode", evsLeft.getChannelAwareMode(), evsRight.getChannelAwareMode());
            diff.compare("evsParams.useHeaderFullOnly", evsLeft.getUseHeaderFullOnly(), evsRight.getUseHeaderFullOnly());
            diff.compare("evsParams.codecModeRequest", evsLeft.getCodecModeRequest(), evsRight.getCodecModeRequest());
        }
        return diff.fields.toString();
    }

    static String between(VideoConfig expected, VideoConfig actual) {
        if (actual == null) return "config";
        MediaConfigDifferences diff = new MediaConfigDifferences();
        diff.rtp(expected, actual);
        diff.compare("videoMode", expected.getVideoMode(), actual.getVideoMode());
        diff.compare("codecType", expected.getCodecType(), actual.getCodecType());
        diff.compare("framerate", expected.getFramerate(), actual.getFramerate());
        diff.compare("bitrate", expected.getBitrate(), actual.getBitrate());
        diff.compare("codecProfile", expected.getCodecProfile(), actual.getCodecProfile());
        diff.compare("codecLevel", expected.getCodecLevel(), actual.getCodecLevel());
        diff.compare("intraFrameIntervalSec", expected.getIntraFrameIntervalSec(), actual.getIntraFrameIntervalSec());
        diff.compare("packetizationMode", expected.getPacketizationMode(), actual.getPacketizationMode());
        diff.compare("cameraId", expected.getCameraId(), actual.getCameraId());
        diff.compare("cameraZoom", expected.getCameraZoom(), actual.getCameraZoom());
        diff.compare("resolutionWidth", expected.getResolutionWidth(), actual.getResolutionWidth());
        diff.compare("resolutionHeight", expected.getResolutionHeight(), actual.getResolutionHeight());
        diff.compare("pauseImagePath", expected.getPauseImagePath(), actual.getPauseImagePath());
        diff.compare("deviceOrientationDegree", expected.getDeviceOrientationDegree(), actual.getDeviceOrientationDegree());
        diff.compare("cvoValue", expected.getCvoValue(), actual.getCvoValue());
        diff.compare("rtcpFbTypes", expected.getRtcpFbTypes(), actual.getRtcpFbTypes());
        diff.compare("maxMtuBytes", expected.getMaxMtuBytes(), actual.getMaxMtuBytes());
        return diff.fields.toString();
    }
}
