const { sha256, hmac, pbkdf2 } = require('./crypto.js');
const { performance } = require('perf_hooks');

console.log("==========================================");
console.log("  PERFORMANCE BENCHMARKS");
console.log("==========================================\n");

// Генерируем строку размером 1 Мегабайт
const data1MB = "A".repeat(1024 * 1024);

// 1. Замер SHA-256
const startSha = performance.now();
sha256(data1MB);
const endSha = performance.now();
const timeSha = endSha - startSha;
console.log(`1. SHA-256 Speed: ~${(1000 / timeSha).toFixed(2)} MB/second`);

// 2. Замер HMAC
const startHmac = performance.now();
hmac("secret_key", data1MB);
const endHmac = performance.now();
const timeHmac = endHmac - startHmac;
console.log(`2. HMAC Speed:    ~${(1000 / timeHmac).toFixed(2)} MB/second`);

// 3. Замер PBKDF2 (100,000 итераций)
console.log("\nRunning PBKDF2 (100,000 iterations)... Please wait.");
const startPbkdf2 = performance.now();
pbkdf2("password", "salt", 100000, 32);
const endPbkdf2 = performance.now();
console.log(`3. PBKDF2 Time:   ${(endPbkdf2 - startPbkdf2).toFixed(2)} milliseconds`);