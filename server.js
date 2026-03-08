// server.js
const express = require('express');
const cryptoJs = require('./crypto.js');
const fs = require('fs');
const path = require('path');

const app = express();
app.use(express.json());

const DB_FILE = path.join(__dirname, 'passwords.json');

// Инициализация "базы данных"
if (!fs.existsSync(DB_FILE)) {
    fs.writeFileSync(DB_FILE, JSON.stringify([]));
}

// 3.2.1 Hashing Tool [cite: 161-165]
app.post('/api/hash', (req, res) => {
    const { text } = req.body;
    res.json({ hash: cryptoJs.sha256(text) });
});

// 3.2.2 HMAC Tool [cite: 166-170]
app.post('/api/hmac', (req, res) => {
    const { key, message } = req.body;
    res.json({ hmac: cryptoJs.hmac(key, message) });
});

// 3.2.3 Password Manager - Store [cite: 171-175]
app.post('/api/password/store', (req, res) => {
    const { username, password } = req.body;
    
    // Генерируем "случайную" соль 
    const salt = Math.random().toString(36).substring(2, 18); 
    const hash = cryptoJs.pbkdf2(password, salt, 100000, 32); // 100k итераций [cite: 174]

    const users = JSON.parse(fs.readFileSync(DB_FILE));
    users.push({ username, salt, hash });
    fs.writeFileSync(DB_FILE, JSON.stringify(users, null, 2));

    res.json({ message: "User created securely!" });
});

// 3.2.3 Password Manager - Verify [cite: 176]
app.post('/api/password/verify', (req, res) => {
    const { username, password } = req.body;
    const users = JSON.parse(fs.readFileSync(DB_FILE));
    
    const user = users.find(u => u.username === username);
    if (!user) return res.status(404).json({ error: "User not found" });

    const checkHash = cryptoJs.pbkdf2(password, user.salt, 100000, 32);
    if (checkHash === user.hash) {
        res.json({ message: "Login successful!" });
    } else {
        res.status(401).json({ error: "Invalid password" });
    }
});

// 3.2.4 Key Derivation Tool [cite: 178-184]
app.post('/api/kdf/pbkdf2', (req, res) => {
    const { password, salt, iterations, length } = req.body;
    res.json({ derivedKey: cryptoJs.pbkdf2(password, salt, iterations, length) });
});

app.post('/api/kdf/hkdf', (req, res) => {
    const { ikm, salt, info, length } = req.body;
    res.json({ derivedKey: cryptoJs.hkdf(ikm, salt, info, length) });
});

// Запуск сервера
const PORT = 3000;
app.listen(PORT, () => {
    console.log(`SIS 2 Crypto App running on http://localhost:${PORT}`);
    console.log(`Test SHA256 of 'abc':`, cryptoJs.sha256('abc'));
});