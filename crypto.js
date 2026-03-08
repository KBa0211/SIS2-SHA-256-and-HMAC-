const fs = require('fs');

// --- 1. УТИЛИТЫ И КОНСТАНТЫ SHA-256 ---
const ROTR = (n, x) => ((x >>> n) | (x << (32 - n))) >>> 0;
const SHR = (n, x) => x >>> n;
const Ch = (x, y, z) => (x & y) ^ (~x & z);
const Maj = (x, y, z) => (x & y) ^ (x & z) ^ (y & z);
const Sigma0 = (x) => ROTR(2, x) ^ ROTR(13, x) ^ ROTR(22, x);
const Sigma1 = (x) => ROTR(6, x) ^ ROTR(11, x) ^ ROTR(25, x);
const sigma0 = (x) => ROTR(7, x) ^ ROTR(18, x) ^ SHR(3, x);
const sigma1 = (x) => ROTR(17, x) ^ ROTR(19, x) ^ SHR(10, x);

const K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
];

// --- 2. SHA-256 ---
function sha256Buffer(msgBuf) {
    let H = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    
    let bitLen = msgBuf.length * 8;
    let padLen = msgBuf.length + 1 + 8;
    let kZeros = (64 - (padLen % 64)) % 64; 
    
    let padded = Buffer.alloc(padLen + kZeros);
    msgBuf.copy(padded);
    padded[msgBuf.length] = 0x80;
    
    let highBits = Math.floor(bitLen / Math.pow(2, 32));
    let lowBits = bitLen >>> 0;
    padded.writeUInt32BE(highBits, padded.length - 8);
    padded.writeUInt32BE(lowBits, padded.length - 4);

    for (let i = 0; i < padded.length; i += 64) {
        let W = new Array(64);
        for (let t = 0; t < 16; t++) W[t] = padded.readUInt32BE(i + t * 4);
        for (let t = 16; t < 64; t++) W[t] = (sigma1(W[t - 2]) + W[t - 7] + sigma0(W[t - 15]) + W[t - 16]) >>> 0;

        let [a, b, c, d, e, f, g, h] = H;

        for (let t = 0; t < 64; t++) {
            let T1 = (h + Sigma1(e) + Ch(e, f, g) + K[t] + W[t]) >>> 0;
            let T2 = (Sigma0(a) + Maj(a, b, c)) >>> 0;
            h = g; g = f; f = e; e = (d + T1) >>> 0;
            d = c; c = b; b = a; a = (T1 + T2) >>> 0;
        }

        H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
        H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
    }

    let out = Buffer.alloc(32);
    for (let i = 0; i < 8; i++) out.writeUInt32BE(H[i], i * 4);
    return out;
}

function sha256(message) {
    return sha256Buffer(Buffer.from(message, 'utf8')).toString('hex');
}

// --- 3. HMAC ---
function hmacBuffer(keyBuf, msgBuf) {
    let K = keyBuf;
    if (K.length > 64) K = sha256Buffer(K);
    if (K.length < 64) {
        let pad = Buffer.alloc(64);
        K.copy(pad);
        K = pad;
    }

    let ipad = Buffer.alloc(64, 0x36);
    let opad = Buffer.alloc(64, 0x5c);
    let innerKey = Buffer.alloc(64);
    let outerKey = Buffer.alloc(64);

    for (let i = 0; i < 64; i++) {
        innerKey[i] = K[i] ^ ipad[i];
        outerKey[i] = K[i] ^ opad[i];
    }

    let innerHash = sha256Buffer(Buffer.concat([innerKey, msgBuf]));
    return sha256Buffer(Buffer.concat([outerKey, innerHash]));
}

function hmac(key, message) {
    return hmacBuffer(Buffer.from(key, 'utf8'), Buffer.from(message, 'utf8')).toString('hex');
}

// --- 4. PBKDF2 ---
function pbkdf2(password, salt, iterations, keyLen) {
    let passBuf = Buffer.from(password, 'utf8');
    let saltBuf = Buffer.from(salt, 'utf8');
    let blocksCount = Math.ceil(keyLen / 32);
    let dk = Buffer.alloc(0);

    for (let i = 1; i <= blocksCount; i++) {
        let blockNumBuf = Buffer.alloc(4);
        blockNumBuf.writeUInt32BE(i, 0);
        
        let U = hmacBuffer(passBuf, Buffer.concat([saltBuf, blockNumBuf]));
        let T = Buffer.from(U);

        for (let iter = 1; iter < iterations; iter++) {
            U = hmacBuffer(passBuf, U);
            for (let b = 0; b < 32; b++) T[b] ^= U[b];
        }
        dk = Buffer.concat([dk, T]);
    }
    return dk.slice(0, keyLen).toString('hex');
}

// --- 5. HKDF ---
function hkdf(ikm, salt, info, length) {
    let ikmBuf = Buffer.from(ikm, 'utf8');
    let saltBuf = Buffer.from(salt || '', 'utf8');
    let infoBuf = Buffer.from(info || '', 'utf8');

    let PRK = hmacBuffer(saltBuf, ikmBuf);

    let N = Math.ceil(length / 32);
    let T = Buffer.alloc(0);
    let okm = Buffer.alloc(0);

    for (let i = 1; i <= N; i++) {
        let counterBuf = Buffer.alloc(1);
        counterBuf.writeUInt8(i, 0);
        T = hmacBuffer(PRK, Buffer.concat([T, infoBuf, counterBuf]));
        okm = Buffer.concat([okm, T]);
    }
    return okm.slice(0, length).toString('hex');
}

module.exports = { sha256, hmac, pbkdf2, hkdf };