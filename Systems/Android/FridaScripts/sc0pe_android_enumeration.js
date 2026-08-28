// CogniDroid - Android Dynamic Analysis Script
// Hooks auto-activate on load via Java.perform() — no RPC call needed

var capturedData = {
    socket_connections: [],
    dns_lookups: [],
    sms_events: [],
    http_urls: [],
    clipboard_reads: []
};

// Auto-activate all hooks immediately when script loads
Java.perform(function () {

    // 1. Socket connections (C2 server detection)
    try {
        var Socket = Java.use("java.net.Socket");
        Socket.connect.overload('java.net.SocketAddress').implementation = function (endpoint) {
            var ep = endpoint.toString();
            console.log("[SOCKET] connect -> " + ep);
            capturedData.socket_connections.push(ep);
            return this.connect.apply(this, arguments);
        };
    } catch(e) {}

    // 2. DNS resolution (tracks domains the app contacts)
    try {
        var InetAddress = Java.use("java.net.InetAddress");
        InetAddress.getAllByName.overload('java.lang.String').implementation = function (host) {
            if (host && host.length > 0) {
                console.log("[DNS] resolve -> " + host);
                capturedData.dns_lookups.push(host);
            }
            return this.getAllByName.apply(this, arguments);
        };
    } catch(e) {}

    // 3. SMS sending (OTP theft detection — key banking malware indicator)
    try {
        var SmsManager = Java.use("android.telephony.SmsManager");
        SmsManager.sendTextMessage.implementation = function (dest, src, text, sent, delivery) {
            console.log("[SMS] sendTextMessage -> dest:" + dest + " text:" + text);
            capturedData.sms_events.push({ dest: dest, text: text });
            return this.sendTextMessage.apply(this, arguments);
        };
    } catch(e) {}

    // 4. HTTP URL capture (network C2 communication)
    try {
        var URL = Java.use("java.net.URL");
        URL.$init.overload('java.lang.String').implementation = function (url) {
            if (url && (url.startsWith("http://") || url.startsWith("https://"))) {
                console.log("[HTTP] URL -> " + url);
                capturedData.http_urls.push(url);
            }
            return this.$init.apply(this, arguments);
        };
    } catch(e) {}

    // 5. Clipboard reads (credential/OTP harvesting)
    try {
        var ClipboardManager = Java.use("android.content.ClipboardManager");
        ClipboardManager.getPrimaryClip.implementation = function () {
            var clip = this.getPrimaryClip.apply(this, arguments);
            if (clip) {
                try {
                    var text = clip.getItemAt(0).getText().toString();
                    console.log("[CLIPBOARD] read -> " + text);
                    capturedData.clipboard_reads.push(text);
                } catch(e2) {}
            }
            return clip;
        };
    } catch(e) {}

});

// RPC exports — Python calls these
rpc.exports = {
    readBytes: function(address, size) {
        return Memory.readByteArray(ptr(address), size);
    },
    enumerateRanges: function(prot) {
        return Process.enumerateRangesSync({protection: prot, coalesce: true});
    },
    getCapturedData: function() {
        return capturedData;
    },
    // kept for backwards compat — hooks are now auto-activated above
    hookSocketConnect: function() {},
    hookInetAddressGetAllByName: function() {}
};