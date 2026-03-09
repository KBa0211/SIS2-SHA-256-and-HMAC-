const { sha256, hmac, pbkdf2 } = require('./crypto.js');

console.log("==========================================");
console.log("  RUNNING CRYPTOGRAPHIC TESTS");
console.log("==========================================\n");

// --- 1. SHA-256 Test Vectors (NIST) ---
console.log("--- 1. SHA-256 (NIST Vectors) ---");
const shaTest1 = sha256("abc");
const shaExp1 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
console.log(`Test 1 ("abc"): \nExpected: ${shaExp1}\nGot:      ${shaTest1}\nResult:   ${shaTest1 === shaExp1 ? 'PASS' : 'FAIL'}\n`);

const shaTest2 = sha256("");
const shaExp2 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
console.log(`Test 2 (empty string): \nExpected: ${shaExp2}\nGot:      ${shaTest2}\nResult:   ${shaTest2 === shaExp2 ? 'PASS' : 'FAIL'}\n`);

const shaTest3 = sha256("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq");
const shaExp3 = "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1";
console.log(`Test 3 (long string): \nExpected: ${shaExp3}\nGot:      ${shaTest3}\nResult:   ${shaTest3 === shaExp3 ? 'PASS' : 'FAIL'}\n`);

// --- 2. HMAC Test Vectors (RFC 4231) ---
console.log("--- 2. HMAC (RFC 4231 Vectors) ---");
const hmacKey = "\x0b".repeat(20); // 20-byte key of 0x0b
const hmacData = "Hi There";
const hmacTest1 = hmac(hmacKey, hmacData);
const hmacExp1 = "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7";
console.log(`Test 1 ("Hi There"): \nExpected: ${hmacExp1}\nGot:      ${hmacTest1}\nResult:   ${hmacTest1 === hmacExp1 ? 'PASS' : 'FAIL'}\n`);

// --- 3. PBKDF2 Test Vectors (RFC 6070) ---
console.log("--- 3. PBKDF2 (RFC 6070 Vectors) ---");
const pbkdf2Test1 = pbkdf2("password", "salt", 1, 20);
const pbkdf2Exp1 = "0c60c80f961f0e71f3a9b524af6012062fe037a6";
console.log(`Test 1 (1 iteration, 20 bytes): \nExpected: ${pbkdf2Exp1}\nGot:      ${pbkdf2Test1}\nResult:   ${pbkdf2Test1 === pbkdf2Exp1 ? 'PASS' : 'FAIL'}\n`);