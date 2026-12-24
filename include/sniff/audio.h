// Identifies audio from its bytes, without decoding it, and reads what servers
// and playlists declare about it. No I/O and no exceptions.
#pragma once
#include <string>
#include <string_view>
#include <vector>

namespace sniff {

// Marks of protection in the data itself.
struct Protection {
    bool encrypted = false;            // MP4: the audio track is an encrypted one
    bool sample_aes = false;           // MPEG-TS: the stream type says sample encryption
    bool scrambled = false;            // MPEG-TS: audio packets carry the scrambling mark
    std::string scheme;                // cenc, cbcs, cens or cbc1, as written in the data
    int iv_size = -1;                  // bytes per sample, 0 for one constant IV, -1 when not stated
    std::vector<std::string> systems;  // system ids of the pssh boxes
};

struct AudioFormat {
    std::string container;  // adts, loas, mpeg audio, ac-3, e-ac-3, flac, ogg, mpeg-ts, mp4; empty when nothing was recognized
    std::string codec;      // aac, mp3, mp2, mp1, ac-3, e-ac-3, opus, vorbis, flac, speex; empty when the container does not tell
    std::string profile;    // as written in the data, for example "LC"
    // How much the data says about an AAC profile. stated: a decoder configuration names it. core: only the AAC core is
    // named, and HE-AAC could be on top of it. none: the codec has no profile, or no configuration was seen.
    std::string profile_basis = "none";
    std::string evidence;   // what was seen, for a person to read
    std::string other;      // "web page" or "text" when the data is not audio at all
    int sample_rate = 0, channels = 0, frames = 0;
    double header_kbps = 0;            // the same bitrate in every frame header, else 0
    double kbps = 0, seconds = 0;      // measured: frame bytes over frame time
    bool certain = false;              // the container is a fact
    bool codec_certain = false;        // the codec was seen in the audio itself or in its decoder setup, so it is a fact
    bool needs_init = false;           // MP4 fragment: the codec is in the initialization section
    bool video = false;
    Protection protection;
};
AudioFormat detectAudio(std::string_view data);

// A declaration such as "audio/aacp" or "mp4a.40.2", reduced to what it claims.
struct Claim { std::string codec = {}, container = {}, profile = {}; };  // profile: of AAC, in the words of AudioFormat
Claim claimFromContentType(const std::string& type);
Claim claimFromCodecs(const std::string& codecs);  // the first audio entry of a CODECS list
Claim hintFromUrl(const std::string& url);         // file extension, else a word such as "aac" in the path
bool agrees(const Claim& claim, const AudioFormat& seen);
// What the data says about a claim. Nothing is a match until the codec was observed.
enum class Verdict { None, Match, Mismatch, Unverified };  // None: the declaration names no format
Verdict judge(const Claim& claim, const AudioFormat& seen);
// The same for the profile alone, so that a matching codec family cannot hide a wrong profile. `why` explains an open answer.
Verdict judgeProfile(const Claim& claim, const AudioFormat& seen, std::string& why);

std::string withoutIcy(std::string_view body, std::size_t metaint);  // the audio with the metadata blocks taken out

}  // namespace sniff
