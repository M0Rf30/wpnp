//! Message numbers (07, decimal). Direction is noted per constant; a number often means different
//! things in the two directions.

macro_rules! tys {
    ($($(#[$m:meta])* $name:ident = $n:expr;)*) => { $($(#[$m])* pub const $name: u16 = $n;)* };
}

tys! {
    /// S→C generic error / failure text.
    ERROR = 0;
    /// C→S login.
    LOGIN = 2;
    /// S→C login accepted (`<email>`).
    LOGIN_ACK = 3;
    /// C→S client version check; S→C empty answer.
    VERSION_CHECK = 4;
    /// S→C auto-upgrade notice (ignored).
    UPGRADE = 5;
    /// C→S new-user login.
    NEW_USER_LOGIN = 6;
    /// C→S nick pre-check.
    NICK_CHECK = 7;
    /// S→C nick is free.
    NICK_FREE = 8;
    /// S→C nick is registered.
    NICK_REGISTERED = 9;
    /// S→C invalid nick.
    NICK_INVALID = 10;
    /// Old echo before login (do not rely on).
    ECHO_PRE_LOGIN = 11;
    /// Old echo answer.
    ECHO_REPLY = 12;
    /// Old echo answer.
    ECHO_OK = 13;
    /// C→S login options (ignored).
    LOGIN_OPTIONS = 14;
    /// C→S add one file (legacy).
    SHARE_ADD = 100;
    /// C→S remove one file.
    SHARE_REMOVE = 102;
    /// C→S unshare all; S→C `<count>`.
    UNSHARE_ALL = 110;
    /// C→S search.
    SEARCH = 200;
    /// S→C search result.
    SEARCH_RESULT = 201;
    /// S→C end of search.
    SEARCH_END = 202;
    /// C→S request a file.
    DOWNLOAD_REQUEST = 203;
    /// S→C where to fetch the file.
    DOWNLOAD_ACK = 204;
    /// Private message, both directions.
    PRIVATE_MSG = 205;
    /// S→C cannot download.
    DOWNLOAD_ERROR = 206;
    /// C→S add to hotlist.
    HOTLIST_ADD = 207;
    /// C→S add to hotlist (alternate).
    HOTLIST_ADD2 = 208;
    /// S→C hotlist user online.
    USER_ONLINE = 209;
    /// S→C hotlist user offline.
    USER_OFFLINE = 210;
    /// C→S browse a user.
    BROWSE = 211;
    /// S→C browse entry.
    BROWSE_ENTRY = 212;
    /// S→C end of browse.
    BROWSE_END = 213;
    /// S→C statistics; C→S request.
    STATS = 214;
    /// C→S resume search.
    RESUME_SEARCH = 215;
    /// S→C resume search result.
    RESUME_RESULT = 216;
    /// S→C resume search end.
    RESUME_END = 217;
    /// C→S download begins.
    DOWNLOAD_BEGIN = 218;
    /// C→S download ends.
    DOWNLOAD_END = 219;
    /// C→S upload begins.
    UPLOAD_BEGIN = 220;
    /// C→S upload ends.
    UPLOAD_END = 221;
    /// C→S optional ports (ignored).
    OPTIONAL_PORTS = 300;
    /// S→C hotlist ack.
    HOTLIST_ACK = 301;
    /// S→C hotlist refused.
    HOTLIST_ERROR = 302;
    /// C→S hotlist remove.
    HOTLIST_REMOVE = 303;
    /// S→C the server drops the client.
    DISCONNECT = 316;
    /// C→S list ignores; S→C end with count.
    IGNORE_LIST = 320;
    /// S→C one ignore entry.
    IGNORE_ENTRY = 321;
    /// Ignore a nick (ack in S→C).
    IGNORE_ADD = 322;
    /// Unignore a nick (ack in S→C).
    IGNORE_REMOVE = 323;
    /// S→C not ignored.
    NOT_IGNORED = 324;
    /// S→C already ignored.
    ALREADY_IGNORED = 325;
    /// C→S clear ignore list; S→C count.
    IGNORE_CLEAR = 326;
    /// C→S join a channel.
    CHANNEL_JOIN = 400;
    /// C→S part; S→C echo.
    CHANNEL_PART = 401;
    /// C→S public message.
    CHANNEL_PUBLIC = 402;
    /// S→C public message.
    CHANNEL_MESSAGE = 403;
    /// S→C text notice.
    NOTICE = 404;
    /// S→C join accepted.
    CHANNEL_JOIN_OK = 405;
    /// S→C someone joined.
    CHANNEL_USER_JOINED = 406;
    /// S→C someone left.
    CHANNEL_USER_LEFT = 407;
    /// S→C channel member entry.
    CHANNEL_MEMBER = 408;
    /// S→C end of member list.
    CHANNEL_MEMBERS_END = 409;
    /// Channel topic, both directions.
    CHANNEL_TOPIC = 410;
    /// C→S ban list; S→C end.
    CHANNEL_BAN_LIST = 420;
    /// S→C ban entry.
    CHANNEL_BAN_ENTRY = 421;
    /// C→S channel ban.
    CHANNEL_BAN = 422;
    /// C→S channel unban.
    CHANNEL_UNBAN = 423;
    /// C→S clear channel bans.
    CHANNEL_CLEAR_BANS = 424;
    /// C→S request a push.
    PUSH_REQUEST = 500;
    /// S→C connect to this downloader and push.
    PUSH = 501;
    /// C→S ask a user's speed.
    SPEED_REQUEST = 600;
    /// S→C a user's speed.
    SPEED_REPLY = 601;
    /// C→S whois.
    WHOIS = 603;
    /// S→C whois answer.
    WHOIS_REPLY = 604;
    /// S→C whois of an offline registered nick.
    WHOIS_OFFLINE = 605;
    /// C→S set level.
    SET_LEVEL = 606;
    /// S→C a downloader wants a file.
    UPLOAD_REQUEST = 607;
    /// C→S accept an upload request.
    UPLOAD_ACCEPT = 608;
    /// C→S accept failed.
    ACCEPT_FAILED = 609;
    /// C→S kill a user.
    KILL = 610;
    /// C→S nuke.
    NUKE = 611;
    /// C→S ban a nick or ip.
    BAN = 612;
    /// C→S force a data port; S→C the new port.
    FORCE_PORT = 613;
    /// C→S unban.
    UNBAN = 614;
    /// C→S ban list; S→C end.
    BAN_LIST = 615;
    /// S→C ip ban entry.
    BAN_ENTRY = 616;
    /// C→S list channels; S→C end.
    CHANNEL_LIST = 617;
    /// S→C channel list entry.
    CHANNEL_LIST_ENTRY = 618;
    /// C→S per-user download limit reached.
    LIMIT_REACHED = 619;
    /// S→C the same, delivered.
    LIMIT_NOTICE = 620;
    /// MOTD line (S→C) or request (C→S).
    MOTD = 621;
    /// C→S muzzle.
    MUZZLE = 622;
    /// C→S unmuzzle.
    UNMUZZLE = 623;
    /// C→S un-nuke.
    UNNUKE = 624;
    /// C→S override a user's speed.
    SET_USER_SPEED = 625;
    /// Could not connect to the data port.
    CANT_CONNECT = 626;
    /// Moderator message.
    MOD_MESSAGE = 627;
    /// Global announcement.
    GLOBAL_MESSAGE = 628;
    /// S→C nick ban entry.
    BAN_NICK_ENTRY = 629;
    /// C→S direct browse request; S→C browse request at the target.
    DIRECT_BROWSE = 640;
    /// C→S accept direct browse; S→C where to connect.
    DIRECT_BROWSE_ACCEPT = 641;
    /// S→C direct browse error.
    DIRECT_BROWSE_ERROR = 642;
    /// C→S cloak.
    CLOAK = 652;
    /// C→S change linespeed.
    CHANGE_SPEED = 700;
    /// C→S change password.
    CHANGE_PASSWORD = 701;
    /// C→S change email.
    CHANGE_EMAIL = 702;
    /// C→S change data port.
    CHANGE_PORT = 703;
    /// S→C another login of your nick.
    DUPLICATE_LOGIN = 748;
    /// Ping the server (or a linked server).
    PING_SERVER = 750;
    /// Ping a user.
    PING_USER = 751;
    /// Answer to a user ping.
    PONG_USER = 752;
    /// C→S change another user's password.
    SET_PASSWORD = 753;
    /// C→S reset a config variable.
    CONFIG_RESET = 800;
    /// C→S server version.
    SERVER_VERSION = 801;
    /// C→S config variable.
    CONFIG = 810;
    /// C→S clear channel.
    CHANNEL_CLEAR = 820;
    /// Redirect a client.
    REDIRECT = 821;
    /// Make a client reconnect through a metaserver.
    RECONNECT = 822;
    /// Channel minimum level.
    CHANNEL_LEVEL = 823;
    /// Emote, both directions.
    CHANNEL_EMOTE = 824;
    /// S→C member entry of a channel listing.
    CHANNEL_USER_ENTRY = 825;
    /// Channel user limit.
    CHANNEL_LIMIT = 826;
    /// C→S extended channel list; S→C end.
    CHANNEL_LIST_EXT = 827;
    /// S→C extended channel list entry.
    CHANNEL_LIST_EXT_ENTRY = 828;
    /// C→S kick.
    CHANNEL_KICK = 829;
    /// C→S list channel members; S→C end.
    CHANNEL_USERS = 830;
    /// C→S share many files of one directory.
    SHARE_ADD_DIR = 870;
    /// Link: user quit.
    LINK_USER_QUIT = 10000;
    /// Link: handshake hello.
    LINK_HELLO = 10010;
    /// Link: handshake digest.
    LINK_DIGEST = 10011;
    /// Link: user share counters.
    LINK_USER_SHARES = 10012;
    /// Link: account registration info.
    LINK_REGISTRATION = 10014;
    /// Link: remote search.
    LINK_SEARCH = 10015;
    /// Link: remote search result.
    LINK_SEARCH_RESULT = 10016;
    /// Link: remote search end.
    LINK_SEARCH_END = 10017;
    /// Link: encapsulated raw packet.
    LINK_ENCAP = 10018;
    /// Link: link info.
    LINK_INFO = 10019;
    /// Link: server quit.
    LINK_SERVER_QUIT = 10020;
    /// Link: moderator notice.
    LINK_MOD_NOTICE = 10021;
    /// Link: pong between servers.
    LINK_PONG = 10022;
    /// Link: clock check.
    LINK_TIME = 10023;
    /// Link: whois notice.
    LINK_WHOIS_NOTICE = 10024;
    /// C→S user flags.
    USER_FLAGS = 10050;
    /// C→S link a server.
    LINK_SERVER = 10100;
    /// C→S unlink a server.
    UNLINK_SERVER = 10101;
    /// C→S kill a server.
    KILL_SERVER = 10110;
    /// C→S remove a server entry.
    REMOVE_SERVER = 10111;
    /// C→S list links.
    LIST_LINKS = 10112;
    /// C→S usage statistics.
    STATS_USAGE = 10115;
    /// C→S search-cache statistics.
    STATS_SEARCH_CACHE = 10116;
    /// C→S rehash.
    REHASH = 10117;
    /// C→S client version statistics.
    STATS_CLIENTS = 10118;
    /// C→S which server a nick is on.
    WHICH_SERVER = 10119;
    /// C→S ping all servers.
    PING_ALL_SERVERS = 10120;
    /// C→S who was; S→C the answer.
    WHO_WAS = 10121;
    /// C→S mass kill by ip.
    MASS_KILL = 10122;
    /// C→S histograms.
    HISTOGRAMS = 10123;
    /// C→S (admin statistic).
    STATS_ADMIN = 10125;
    /// C→S register an account.
    REGISTER = 10200;
    /// C→S user mode.
    USER_MODE = 10203;
    /// C→S channel op.
    CHANNEL_OP = 10204;
    /// C→S channel deop.
    CHANNEL_DEOP = 10205;
    /// C→S channel op list (ng-only).
    CHANNEL_OP_LIST = 10206;
    /// C→S drop channel (ng-only).
    CHANNEL_DROP = 10207;
    /// C→S channel wallop.
    CHANNEL_WALLOP = 10208;
    /// C→S channel modes.
    CHANNEL_MODE = 10209;
    /// C→S invite.
    CHANNEL_INVITE = 10210;
    /// C→S voice.
    CHANNEL_VOICE = 10211;
    /// C→S unvoice.
    CHANNEL_UNVOICE = 10212;
    /// C→S channel muzzle.
    CHANNEL_MUZZLE = 10213;
    /// C→S channel unmuzzle.
    CHANNEL_UNMUZZLE = 10214;
    /// Link: end of synchronisation.
    LINK_SYNC_END = 10262;
    /// Link: synchronisation acknowledged.
    LINK_SYNC_ACK = 10263;
    /// C→S add a non-MP3 file.
    SHARE_ADD_TYPED = 10300;
    /// C→S browse by media type (UNVERIFIED).
    BROWSE_TYPED = 10301;
    /// S→C reply to 10301 (UNVERIFIED).
    BROWSE_TYPED_ENTRY = 10302;
}
