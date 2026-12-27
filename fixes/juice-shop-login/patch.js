// Fixes the SQL injection in Juice Shop's login: the input is sent as data, not as part of the command.
// The same change as Juice Shop's own answer (data/static/codefixes/loginAdminChallenge_4_correct.ts).
const fs = require('fs');
const file = '/juice-shop/build/routes/login.js';
const code = fs.readFileSync(file, 'utf8');

const weak = "models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email || ''}' AND password = "
    + "'${security.hash(req.body.password || '')}' AND deletedAt IS NULL`, { model: user_1.UserModel, plain: true })";
const safe = "models.sequelize.query('SELECT * FROM Users WHERE email = $1 AND password = $2 AND deletedAt IS NULL', "
    + "{ bind: [String(req.body.email || ''), security.hash(String(req.body.password || ''))], model: user_1.UserModel, plain: true })";

if (code.split(weak).length !== 2) throw new Error('The weak line was not found exactly once. Is this another version of Juice Shop?');
fs.writeFileSync(file, code.replace(weak, () => safe));
