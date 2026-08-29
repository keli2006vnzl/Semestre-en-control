const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const path = require('path');
const cors = require('cors');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'super-secure-academic-jwt-secret-key-2027';

// Middleware
app.use(express.json());
app.use(cors());
app.use(express.static(path.join(__dirname, 'public')));

// Database Connection
const dbPath = path.resolve(__dirname, 'database.db');
const db = new sqlite3.Database(dbPath, (err) => {
    if (err) {
        console.error('Error opening database', err.message);
    } else {
        console.log('Connected to the SQLite database.');
        initDatabase();
    }
});

// Initialize Tables & Seed Default Admin
function initDatabase() {
    db.serialize(() => {
        db.run(`CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role TEXT DEFAULT 'user',
            status TEXT DEFAULT 'active',
            q1 TEXT NOT NULL,
            q2 TEXT NOT NULL
        )`);

        db.run(`CREATE TABLE IF NOT EXISTS semesters (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            name TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        )`);

        db.run(`CREATE TABLE IF NOT EXISTS subjects (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            semester_id INTEGER,
            name TEXT NOT NULL,
            code TEXT NOT NULL,
            color TEXT NOT NULL,
            notes TEXT,
            FOREIGN KEY(semester_id) REFERENCES semesters(id) ON DELETE CASCADE
        )`);

        db.run(`CREATE TABLE IF NOT EXISTS tps (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            subject_id INTEGER,
            name TEXT NOT NULL,
            pub_date TEXT NOT NULL,
            due_date TEXT NOT NULL,
            FOREIGN KEY(subject_id) REFERENCES subjects(id) ON DELETE CASCADE
        )`);

        // Check if admin exists, if not create default admin securely
        db.get(`SELECT * FROM users WHERE username = 'admin'`, async (err, row) => {
            if (!row) {
                const hashedPassword = await bcrypt.hash('AdminSecure2027*', 10);
                const hashedQ1 = await bcrypt.hash('miau', 10); // Default answer hash
                const hashedQ2 = await bcrypt.hash('caracas', 10);
                db.run(`INSERT INTO users (username, password, role, status, q1, q2) VALUES (?, ?, 'admin', 'active', ?, ?)`,
                    ['admin', hashedPassword, hashedQ1, hashedQ2],
                    (err) => {
                        if (!err) console.log('Default admin account created securely.');
                    }
                );
            }
        });
    });
}

// Authentication Middleware
function verifyToken(req, res, next) {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    if (!token) return res.status(401).json({ error: 'Acceso denegado. Token no proporcionado.' });

    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) return res.status(403).json({ error: 'Token inválido o expirado.' });
        req.user = user;
        next();
    });
}

// Admin Authorization Middleware
function verifyAdmin(req, res, next) {
    verifyToken(req, res, () => {
        if (req.user.role !== 'admin') {
            return res.status(403).json({ error: 'Acceso prohibido. Requiere privilegios de administrador.' });
        }
        next();
    });
}

// --- AUTH ROUTES ---

// Check Username Availability
app.get('/api/auth/check-username/:username', (req, res) => {
    const { username } = req.params;
    db.get(`SELECT id FROM users WHERE username = ?`, [username], (err, row) => {
        if (err) return res.status(500).json({ error: 'Error en servidor' });
        res.json({ available: !row });
    });
});

// Register User
app.post('/api/auth/register', async (req, res) => {
    const { username, password, q1, q2 } = req.body;
    if (!username || !password || !q1 || !q2 || password.length < 8) {
        return res.status(400).json({ error: 'Datos incompletos o contraseña menor a 8 caracteres.' });
    }

    try {
        const hashedPassword = await bcrypt.hash(password, 10);
        const hashedQ1 = await bcrypt.hash(q1.toLowerCase().trim(), 10);
        const hashedQ2 = await bcrypt.hash(q2.toLowerCase().trim(), 10);

        db.run(`INSERT INTO users (username, password, role, status, q1, q2) VALUES (?, ?, 'user', 'active', ?, ?)`,
            [username, hashedPassword, hashedQ1, hashedQ2],
            function(err) {
                if (err) return res.status(400).json({ error: 'El nombre de usuario ya está en uso.' });
                
                // Create a default initial semester for new user
                db.run(`INSERT INTO semesters (user_id, name) VALUES (?, ?)`, [this.lastID, 'Semestre Actual 2027'], (semErr) => {
                    res.json({ success: true, message: 'Usuario registrado exitosamente.' });
                });
            }
        );
    } catch (e) {
        res.status(500).json({ error: 'Error interno al procesar el registro.' });
    }
});

// Login
app.post('/api/auth/login', (req, res) => {
    const { username, password } = req.body;
    db.get(`SELECT * FROM users WHERE username = ?`, [username], async (err, user) => {
        if (err || !user) return res.status(400).json({ error: 'Credenciales inválidas.' });
        if (user.status === 'suspended') return res.status(403).json({ error: 'Tu cuenta ha sido suspendida.' });

        const validPassword = await bcrypt.compare(password, user.password);
        if (!validPassword) return res.status(400).json({ error: 'Credenciales inválidas.' });

        const token = jwt.sign({ id: user.id, username: user.username, role: user.role }, JWT_SECRET, { expiresIn: '12h' });
        res.json({ token, user: { id: user.id, username: user.username, role: user.role } });
    });
});

// Recovery Step 1: Verify User and return existence
app.get('/api/auth/recovery-check/:username', (req, res) => {
    const { username } = req.params;
    db.get(`SELECT id FROM users WHERE username = ?`, [username], (err, user) => {
        if (err || !user) return res.status(404).json({ error: 'Usuario no encontrado.' });
        res.json({ exists: true });
    });
});

// Recovery Step 2: Validate security answers and reset password
app.post('/api/auth/recover', async (req, res) => {
    const { username, ans1, ans2, newPassword } = req.body;
    if (!username || !ans1 || !ans2 || !newPassword || newPassword.length < 8) {
        return res.status(400).json({ error: 'Datos incompletos o contraseña inválida.' });
    }

    db.get(`SELECT * FROM users WHERE username = ?`, [username], async (err, user) => {
        if (err || !user) return res.status(404).json({ error: 'Usuario no encontrado.' });

        const match1 = await bcrypt.compare(ans1.toLowerCase().trim(), user.q1);
        const match2 = await bcrypt.compare(ans2.toLowerCase().trim(), user.q2);

        if (!match1 || !match2) {
            return res.status(400).json({ error: 'Las respuestas de seguridad son incorrectas.' });
        }

        const hashedNewPassword = await bcrypt.hash(newPassword, 10);
        db.run(`UPDATE users SET password = ? WHERE id = ?`, [hashedNewPassword, user.id], (updateErr) => {
            if (updateErr) return res.status(500).json({ error: 'Error al actualizar contraseña.' });
            res.json({ success: true, message: 'Contraseña restablecida con éxito.' });
        });
    });
});

// --- SEMESTERS & DATA ROUTES (Protected) ---

app.get('/api/data', verifyToken, (req, res) => {
    const userId = req.user.id;
    db.all(`SELECT * FROM semesters WHERE user_id = ?`, [userId], (err, semesters) => {
        if (err) return res.status(500).json({ error: 'Error al obtener semestres.' });

        if (semesters.length === 0) {
            return res.json({ semesters: [] });
        }

        let completedSemesters = 0;
        const fullData = [];

        semesters.forEach((sem) => {
            db.all(`SELECT * FROM subjects WHERE semester_id = ?`, [sem.id], (err, subjects) => {
                let subProcessed = 0;
                const subsList = [];

                if (subjects.length === 0) {
                    fullData.push({ id: sem.id, name: sem.name, subjects: [] });
                    completedSemesters++;
                    if (completedSemesters === semesters.length) res.json({ semesters: fullData });
                } else {
                    subjects.forEach((sub) => {
                        db.all(`SELECT * FROM tps WHERE subject_id = ?`, [sub.id], (err, tps) => {
                            subsList.push({ id: sub.id, name: sub.name, code: sub.code, color: sub.color, notes: sub.notes, tps });
                            subProcessed++;
                            if (subProcessed === subjects.length) {
                                fullData.push({ id: sem.id, name: sem.name, subjects: subsList });
                                completedSemesters++;
                                if (completedSemesters === semesters.length) res.json({ semesters: fullData });
                            }
                        });
                    });
                }
            });
        });
    });
});

// Save/Sync entire user academic schedule state
app.post('/api/data', verifyToken, (req, res) => {
    const userId = req.user.id;
    const { semesters } = req.body;

    db.serialize(() => {
        db.run(`BEGIN TRANSACTION`);

        // Delete previous tree for this user to recreate fresh from state sync
        db.all(`SELECT id FROM semesters WHERE user_id = ?`, [userId], (err, rows) => {
            const semIds = rows.map(r => r.id);
            if (semIds.length > 0) {
                const placeholders = semIds.map(() => '?').join(',');
                db.run(`DELETE FROM tps WHERE subject_id IN (SELECT id FROM subjects WHERE semester_id IN (${placeholders}))`, semIds);
                db.run(`DELETE FROM subjects WHERE semester_id IN (${placeholders})`, semIds);
                db.run(`DELETE FROM semesters WHERE user_id = ?`, [userId]);
            }

            if (semesters && semesters.length > 0) {
                semesters.forEach(sem => {
                    db.run(`INSERT INTO semesters (user_id, name) VALUES (?, ?)`, [userId, sem.name], function(err) {
                        const newSemId = this.lastID;
                        if (sem.subjects && sem.subjects.length > 0) {
                            sem.subjects.forEach(sub => {
                                db.run(`INSERT INTO subjects (semester_id, name, code, color, notes) VALUES (?, ?, ?, ?, ?)`,
                                    [newSemId, sub.name, sub.code, sub.color, sub.notes], function(err) {
                                        const newSubId = this.lastID;
                                        if (sub.tps && sub.tps.length > 0) {
                                            sub.tps.forEach(tp => {
                                                db.run(`INSERT INTO tps (subject_id, name, pub_date, due_date) VALUES (?, ?, ?, ?)`,
                                                    [newSubId, tp.name, tp.pub_date, tp.due_date]
                                                );
                                            });
                                        }
                                    }
                                );
                            });
                        }
                    });
                });
            }

            db.run(`COMMIT`, (commitErr) => {
                if (commitErr) {
                    return res.status(500).json({ error: 'Error al sincronizar datos.' });
                }
                res.json({ success: true, message: 'Datos sincronizados exitosamente en servidor.' });
            });
        });
    });
});

// --- ADMIN EXCLUSIVE ROUTES ---

app.get('/api/admin/users', verifyAdmin, (req, res) => {
    db.all(`SELECT id, username, role, status FROM users`, (err, users) => {
        if (err) return res.status(500).json({ error: 'Error al obtener usuarios.' });
        res.json({ users });
    });
});

app.post('/api/admin/users/:id/toggle-status', verifyAdmin, (req, res) => {
    const { id } = req.params;
    db.get(`SELECT status, role FROM users WHERE id = ?`, [id], (err, user) => {
        if (err || !user) return res.status(404).json({ error: 'Usuario no encontrado.' });
        if (user.role === 'admin') return res.status(400).json({ error: 'No se puede suspender a un administrador.' });

        const newStatus = user.status === 'active' ? 'suspended' : 'active';
        db.run(`UPDATE users SET status = ? WHERE id = ?`, [newStatus, id], (updateErr) => {
            if (updateErr) return res.status(500).json({ error: 'Error al actualizar estado.' });
            res.json({ success: true, status: newStatus });
        });
    });
});

app.delete('/api/admin/users/:id', verifyAdmin, (req, res) => {
    const { id } = req.params;
    db.get(`SELECT role FROM users WHERE id = ?`, [id], (err, user) => {
        if (err || !user) return res.status(404).json({ error: 'Usuario no encontrado.' });
        if (user.role === 'admin') return res.status(400).json({ error: 'No se puede eliminar al administrador principal.' });

        db.run(`DELETE FROM users WHERE id = ?`, [id], (delErr) => {
            if (delErr) return res.status(500).json({ error: 'Error al eliminar usuario.' });
            res.json({ success: true, message: 'Usuario eliminado.' });
        });
    });
});

// Catch-all route to serve frontend
app.get('*', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.listen(PORT, () => {
    console.log(`Servidor seguro corriendo en puerto ${PORT}`);
});
```:server.js