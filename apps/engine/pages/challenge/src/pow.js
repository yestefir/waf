var WafPoWSolver = (function () {
  "use strict";

  var enc = typeof TextEncoder !== "undefined" ? new TextEncoder() : {
    encode: function (str) {
      var arr = new Uint8Array(str.length);
      for (var i = 0; i < str.length; i++) arr[i] = str.charCodeAt(i) & 0xff;
      return arr;
    }
  };

  function leadingZeroBits(bytes) {
    var n = 0;
    for (var i = 0; i < bytes.length; i++) {
      var b = bytes[i];
      if (b === 0) {
        n += 8;
        continue;
      }
      var c = 0, mask = 0x80;
      while (mask && (b & mask) === 0) {
        c++;
        mask >>= 1;
      }
      return n + c;
    }
    return n;
  }

  function sha256Bytes(ascii) {
    function rightRotate(value, amount) {
      return (value >>> amount) | (value << (32 - amount));
    }
    var mathPow = Math.pow;
    var maxWord = mathPow(2, 32);
    var i, j;
    var words = [];
    var asciiBitLength = ascii.length * 8;
    var hash = sha256Bytes.h = sha256Bytes.h || [];
    var k = sha256Bytes.k = sha256Bytes.k || [];
    var primeCounter = k.length;
    var isComposite = {};
    for (var candidate = 2; primeCounter < 64; candidate++) {
      if (!isComposite[candidate]) {
        for (i = 0; i < 313; i += candidate) {
          isComposite[i] = candidate;
        }
        hash[primeCounter] = (mathPow(candidate, 0.5) * maxWord) | 0;
        k[primeCounter++] = (mathPow(candidate, 1 / 3) * maxWord) | 0;
      }
    }
    ascii += "\x80";
    while (ascii.length % 64 - 56) ascii += "\x00";
    for (i = 0; i < ascii.length; i++) {
      j = ascii.charCodeAt(i);
      words[i >> 2] |= j << ((3 - i) % 4) * 8;
    }
    words[words.length] = (asciiBitLength / maxWord) | 0;
    words[words.length] = asciiBitLength;
    for (j = 0; j < words.length;) {
      var w = words.slice(j, j += 16);
      var oldHash = hash;
      hash = hash.slice(0, 8);
      for (i = 0; i < 64; i++) {
        var w15 = w[i - 15], w2 = w[i - 2];
        var s0 = rightRotate(w15, 7) ^ rightRotate(w15, 18) ^ (w15 >>> 3);
        var s1 = rightRotate(w2, 17) ^ rightRotate(w2, 19) ^ (w2 >>> 10);
        var ch = (hash[4] & hash[5]) ^ (~hash[4] & hash[6]);
        var maj = (hash[0] & hash[1]) ^ (hash[0] & hash[2]) ^ (hash[1] & hash[2]);
        var temp1 = hash[7] + (rightRotate(hash[4], 6) ^ rightRotate(hash[4], 11) ^ rightRotate(hash[4], 25)) + ch + k[i] + (w[i] = (i < 16) ? w[i] : (w[i - 16] + s0 + w[i - 7] + s1) | 0);
        var temp2 = (rightRotate(hash[0], 2) ^ rightRotate(hash[0], 13) ^ rightRotate(hash[0], 22)) + maj;
        hash = [(temp1 + temp2) | 0].concat(hash);
        hash[4] = (hash[4] + temp1) | 0;
      }
      for (i = 0; i < 8; i++) {
        hash[i] = (hash[i] + oldHash[i]) | 0;
      }
    }
    var out = new Uint8Array(32);
    for (i = 0; i < 8; i++) {
      out[i * 4] = (hash[i] >> 24) & 255;
      out[i * 4 + 1] = (hash[i] >> 16) & 255;
      out[i * 4 + 2] = (hash[i] >> 8) & 255;
      out[i * 4 + 3] = hash[i] & 255;
    }
    return out;
  }

  // crypto.subtle answers each call asynchronously, which in some engines is far
  // slower for short inputs than hashing in JavaScript. Time both and keep the faster.
  async function subtleIsFaster(token) {
    if (!(window.crypto && window.crypto.subtle)) return false;
    var rounds = 64, i;
    var start = performance.now();
    for (i = 0; i < rounds; i++) await crypto.subtle.digest("SHA-256", enc.encode(token + ":" + i));
    var middle = performance.now();
    for (i = 0; i < rounds; i++) sha256Bytes(token + ":" + i);
    return middle - start < performance.now() - middle;
  }

  async function solve(token, difficulty, onProgress) {
    var nonce = 0;
    var expected = Math.pow(2, difficulty);
    var timeout = 240000;
    var deadline = Date.now() + timeout;
    var useSubtle = await subtleIsFaster(token);

    for (;;) {
      var digestBytes;
      if (useSubtle) {
        var buf = await crypto.subtle.digest("SHA-256", enc.encode(token + ":" + nonce));
        digestBytes = new Uint8Array(buf);
      } else {
        digestBytes = sha256Bytes(token + ":" + nonce);
      }
      if (leadingZeroBits(digestBytes) >= difficulty) {
        return String(nonce);
      }
      nonce++;
      if ((nonce & 1023) === 0) {
        if (Date.now() > deadline) {
          throw new Error("proof timeout");
        }
        if (typeof onProgress === "function") {
          var pct = Math.min(94, Math.round((nonce / expected) * 100));
          onProgress(pct);
        }
        await new Promise(function (r) {
          setTimeout(r, 0);
        });
      }
    }
  }

  return {
    solve: solve,
    leadingZeroBits: leadingZeroBits,
    sha256Bytes: sha256Bytes
  };
})();
