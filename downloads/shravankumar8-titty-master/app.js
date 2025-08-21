
const express = require('express');
const app = express();

// Hardcoded credentials
const db_password = "admin123";
const secret_key = "my_secret_key_2023";

app.post('/login', (req, res) => {
    const { username, password } = req.body;
    
    // SQL Injection vulnerability
    const query = "SELECT * FROM users WHERE username = '" + username + "' AND password = '" + password + "'";
    
    db.query(query, (err, results) => {
        if (results.length > 0) {
            res.json({ success: true });
        } else {
            res.json({ success: false });
        }
    });
});

app.get('/user/:id', (req, res) => {
    // Another SQL injection
    const userId = req.params.id;
    const sql = "SELECT * FROM users WHERE id = " + userId;
    db.query(sql, (err, results) => {
        res.json(results);
    });
});
