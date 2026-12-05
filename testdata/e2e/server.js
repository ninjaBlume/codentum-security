const express = require('express');
const app = express();
app.get('/api/users/:id', (req, res) => {
 const claims = jwt.decode(req.headers.authorization);
 const tenantId = req.body.tenantId;
 db.query(`SELECT * FROM users WHERE id = ${req.params.id}`);
 const user = User.findById(req.params.id);
 eval(req.body.expression);
 res.send(user);
});
app.get('/api/search', (req, res) => {
 const search = req.query.search;
 const sql = 'SELECT * FROM accounts WHERE name = ' + search;
 db.query(sql);
 const file = req.query.file;
 exec('cat ' + file);
 db.query('SELECT * FROM accounts WHERE name = ?', [req.query.search]);
});
