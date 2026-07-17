// ============================================
// Security Guard - Advanced Node.js Backend
// ============================================

import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import morgan from 'morgan';
import mongoose from 'mongoose';

// Import models
import User from './models/User.js';
import Stats from './models/Stats.js';
import ActivityLog from './models/ActivityLog.js';
import PhishingReport from './models/PhishingReport.js';
import PasswordStat from './models/PasswordStat.js';
import ScanHistory from './models/ScanHistory.js';
import Message from './models/Message.js';

const app = express();
const PORT = 5000;

// --- Middleware ---
app.use(helmet()); // Security headers
app.use(cors());   // Enable CORS
app.use(express.json()); // Parse JSON bodies
app.use(morgan('dev')); // Logging

// --- Connect to MongoDB ---
const connectDB = async () => {
    try {
        await mongoose.connect('mongodb+srv://yusufabdullahiabubakar418_db_user:<db_password>@security-guard-soc.vep2bnl.mongodb.net/?appName=Security-guard-soc');
        console.log('MongoDB connected successfully');
        
        // Initialize default data if it doesn't exist
        await initializeDefaultData();
    } catch (error) {
        console.error('MongoDB connection error:', error);
        process.exit(1);
    }
};

const initializeDefaultData = async () => {
    // Check if admin user exists
    const adminExists = await User.findOne({ email: 'abdullahiabubakaryusuf170@gmail.com' });
    if (!adminExists) {
        await User.create({
            email: 'abdullahiabubakaryusuf170@gmail.com',
            password: '@habu1234',
            role: 'Admin',
            name: 'Admin'
        });
    }

    // Check if stats exist
    const statsExists = await Stats.findOne();
    if (!statsExists) {
        const userCount = await User.countDocuments();
        await Stats.create({
            totalUsers: userCount
        });
    }

    // Check if activity log exists
    const logExists = await ActivityLog.findOne();
    if (!logExists) {
        await ActivityLog.create({
            action: 'System initialized',
            user: 'System'
        });
    }
};

// --- Helper: Get or Create Stats ---
const getStats = async () => {
    let stats = await Stats.findOne();
    if (!stats) {
        const userCount = await User.countDocuments();
        stats = await Stats.create({ totalUsers: userCount });
    }
    return stats;
};

// --- Helper: Increment Stats ---
const incrementStat = async (key) => {
    const stats = await getStats();
    if (stats[key] !== undefined) {
        stats[key]++;
        await stats.save();
    }
};

// --- Helper: Add Activity Log ---
const addLog = async (action, user) => {
    await ActivityLog.create({
        action,
        user
    });
};

// --- API Endpoints ---

// 1. Authentication: Login
app.post('/api/auth/login', async (req, res) => {
    try {
        const { email, password } = req.body;
        await incrementStat('loginAttempts');

        const inputEmail = email.trim().toLowerCase();
        const user = await User.findOne({ email: inputEmail, password });
        
        if (user) {
            await incrementStat('successfulLogins');
            await addLog('User logged in', user.name);
            return res.json({ success: true, user });
        }

        await incrementStat('failedLogins');
        await addLog('Failed login attempt', inputEmail);
        res.status(401).json({ success: false, message: 'Neural handshake failed: Invalid credentials.' });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

// 2. Authentication: Register
app.post('/api/auth/register', async (req, res) => {
    try {
        const { email, password, name } = req.body;
        const inputEmail = email.trim().toLowerCase();

        const existingUser = await User.findOne({ email: inputEmail });
        if (existingUser) {
            return res.status(400).json({ success: false, message: 'Identity conflict: Email already registered.' });
        }

        const newUser = await User.create({
            email: inputEmail,
            password,
            role: 'User',
            name: name || inputEmail.split('@')[0].toUpperCase()
        });

        // Update stats
        const stats = await getStats();
        stats.totalUsers = await User.countDocuments();
        await stats.save();

        await addLog('New user registered', newUser.name);
        res.json({ success: true, user: newUser });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

// 3. Authentication: Recover
app.post('/api/auth/recover', async (req, res) => {
    try {
        const { email } = req.body;
        const inputEmail = email.trim().toLowerCase();

        const user = await User.findOne({ email: inputEmail });
        if (user) {
            await addLog('Password recovery requested', user.name);
            res.json({ success: true, name: user.name, password: user.password });
        } else {
            res.status(404).json({ success: false, message: 'Neural link error: Identity not found.' });
        }
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

// 4. Tools: Password Analysis
app.post('/api/tools/password-analyze', async (req, res) => {
    try {
        const { password, userId } = req.body;
        await incrementStat('passwordsAnalyzed');

        const checks = {
            length: password.length >= 8,
            upper: /[A-Z]/.test(password),
            lower: /[a-z]/.test(password),
            number: /[0-9]/.test(password),
            symbol: /[^A-Za-z0-9]/.test(password)
        };

        const score = Object.values(checks).filter(Boolean).length;
        let label = 'WEAK';
        if (score === 5) {
            label = 'STRONG';
            await incrementStat('strongPasswords');
        } else if (score >= 3) {
            label = 'MEDIUM';
        } else {
            await incrementStat('weakPasswords');
        }

        // Save to password stats history
        await PasswordStat.create({
            userId,
            score,
            label
        });

        // Save to scan history if userId provided
        if (userId) {
            await ScanHistory.create({
                userId,
                type: 'password',
                result: { score, label }
            });
        }

        const user = userId ? await User.findById(userId) : null;
        await addLog('Password analyzed', user?.name || 'Anonymous');
        res.json({ score, label, checks });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

// 5. Tools: Phishing Scan
app.post('/api/tools/phishing-scan', async (req, res) => {
    try {
        const { url, userId } = req.body;
        await incrementStat('urlsScanned');

        let status = 'SAFE';
        let score = Math.floor(Math.random() * 10) + 5;
        let details = 'No malicious indicators found in current heuristics.';
        let reasons = [];

        const suspiciousWords = ['verify', 'secure-login', 'update-account', 'bonus', 'free'];
        const hasSuspiciousWord = suspiciousWords.some(word => url.toLowerCase().includes(word));
        const isNotHttps = !url.toLowerCase().startsWith('https://');
        const hasAtSymbol = url.includes('@');
        const isXyz = url.toLowerCase().endsWith('.xyz');

        if (hasAtSymbol || isXyz) {
            status = 'DANGEROUS';
            score = Math.floor(Math.random() * 10) + 90;
            details = 'High-risk indicators detected: Malicious TLD or URL obfuscation.';
            reasons.push('Malicious TLD or @ symbol');
            await incrementStat('dangerousUrls');
        } else if (hasSuspiciousWord || isNotHttps) {
            status = 'SUSPICIOUS';
            score = Math.floor(Math.random() * 20) + 55;
            details = 'Moderate risk: Potential phishing keywords or insecure protocol.';
            reasons.push('Phishing keywords or non-HTTPS');
        }

        // Save to phishing reports
        const report = await PhishingReport.create({
            url,
            status,
            score,
            details,
            reasons,
            userId
        });

        // Save to scan history if userId provided
        if (userId) {
            await ScanHistory.create({
                userId,
                type: 'phishing',
                result: { url, status, score }
            });
        }

        const user = userId ? await User.findById(userId) : null;
        await addLog('URL scanned for phishing', user?.name || 'Anonymous');
        res.json(report);
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

// 6. Stats: Global Telemetry
app.get('/api/stats', async (req, res) => {
    try {
        const stats = await getStats();
        res.json(stats);
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

// 7. Admin: Get All Users
app.get('/api/admin/users', async (req, res) => {
    try {
        const users = await User.find().select('-password');
        res.json(users);
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

// 8. Admin: Create User
app.post('/api/admin/users', async (req, res) => {
    try {
        const { email, password, name, role } = req.body;
        const inputEmail = email.trim().toLowerCase();

        const existingUser = await User.findOne({ email: inputEmail });
        if (existingUser) {
            return res.status(400).json({ success: false, message: 'Email already registered.' });
        }

        const newUser = await User.create({
            email: inputEmail,
            password,
            role: role || 'User',
            name: name || inputEmail.split('@')[0].toUpperCase()
        });

        // Update stats
        const stats = await getStats();
        stats.totalUsers = await User.countDocuments();
        await stats.save();

        await addLog('User created by admin', newUser.name);
        const userWithoutPassword = newUser.toObject();
        delete userWithoutPassword.password;
        res.json({ success: true, user: userWithoutPassword });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

// 9. Admin: Update User
app.put('/api/admin/users/:id', async (req, res) => {
    try {
        const userId = req.params.id;
        const { email, password, name, role, profilePicture } = req.body;

        const updateData = {};
        if (email) updateData.email = email.toLowerCase();
        if (password) updateData.password = password;
        if (name) updateData.name = name;
        if (role) updateData.role = role;
        if (profilePicture) updateData.profilePicture = profilePicture;

        const updatedUser = await User.findByIdAndUpdate(userId, updateData, { new: true });

        if (!updatedUser) {
            return res.status(404).json({ success: false, message: 'User not found.' });
        }

        await addLog('User updated by admin', updatedUser.name);
        const userWithoutPassword = updatedUser.toObject();
        delete userWithoutPassword.password;
        res.json({ success: true, user: userWithoutPassword });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

// 10. Admin: Delete User
app.delete('/api/admin/users/:id', async (req, res) => {
    try {
        const userId = req.params.id;
        
        // Check if it's the admin user
        const adminUser = await User.findOne({ email: 'abdullahiabubakaryusuf170@gmail.com' });
        if (adminUser && adminUser._id.toString() === userId) {
            return res.status(403).json({ success: false, message: 'Cannot delete main admin account.' });
        }

        const deletedUser = await User.findByIdAndDelete(userId);
        if (!deletedUser) {
            return res.status(404).json({ success: false, message: 'User not found.' });
        }

        // Update stats
        const stats = await getStats();
        stats.totalUsers = await User.countDocuments();
        await stats.save();

        await addLog('User deleted by admin', deletedUser.name);
        res.json({ success: true });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

// 11. Admin: Get Activity Logs
app.get('/api/admin/logs', async (req, res) => {
    try {
        const logs = await ActivityLog.find().sort({ createdAt: -1 });
        res.json(logs);
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

// 12. Admin: Delete Activity Log
app.delete('/api/admin/logs/:id', async (req, res) => {
    try {
        await ActivityLog.findByIdAndDelete(req.params.id);
        res.json({ success: true });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

// 13. Admin: Clear All Activity Logs
app.post('/api/admin/logs/clear', async (req, res) => {
    try {
        await ActivityLog.deleteMany({});
        res.json({ success: true });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

// 14. Admin: Get Phishing Reports
app.get('/api/admin/phishing-reports', async (req, res) => {
    try {
        const reports = await PhishingReport.find().sort({ createdAt: -1 }).populate('userId', 'name');
        res.json(reports);
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

// 15. Admin: Delete Phishing Report
app.delete('/api/admin/phishing-reports/:id', async (req, res) => {
    try {
        await PhishingReport.findByIdAndDelete(req.params.id);
        res.json({ success: true });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

// 16. Admin: Clear All Phishing Reports
app.post('/api/admin/phishing-reports/clear', async (req, res) => {
    try {
        await PhishingReport.deleteMany({});
        res.json({ success: true });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

// 17. Admin: Get Password Stats History
app.get('/api/admin/password-stats', async (req, res) => {
    try {
        const stats = await PasswordStat.find().sort({ createdAt: -1 }).populate('userId', 'name');
        res.json(stats);
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

// 18. Admin: Delete Password Stat
app.delete('/api/admin/password-stats/:id', async (req, res) => {
    try {
        await PasswordStat.findByIdAndDelete(req.params.id);
        res.json({ success: true });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

// 19. Admin: Clear All Password Stats
app.post('/api/admin/password-stats/clear', async (req, res) => {
    try {
        await PasswordStat.deleteMany({});
        res.json({ success: true });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

// 20. Admin: Manage System Settings
app.put('/api/admin/settings', async (req, res) => {
    try {
        const { systemStatus } = req.body;
        const stats = await getStats();
        
        if (systemStatus) {
            stats.systemStatus = systemStatus;
            await stats.save();
            await addLog('System settings updated', 'Admin');
        }
        
        res.json({ success: true, stats });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

// 21. Admin: Reset All Stats
app.post('/api/admin/stats/reset', async (req, res) => {
    try {
        const stats = await getStats();
        stats.loginAttempts = 0;
        stats.successfulLogins = 0;
        stats.failedLogins = 0;
        stats.urlsScanned = 0;
        stats.dangerousUrls = 0;
        stats.passwordsAnalyzed = 0;
        stats.strongPasswords = 0;
        stats.weakPasswords = 0;
        stats.systemStatus = 'OPTIMAL';
        await stats.save();
        await addLog('All system stats reset', 'Admin');
        res.json({ success: true });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

// 22. User: Get Own Scan History
app.get('/api/user/history/:userId', async (req, res) => {
    try {
        const userId = req.params.userId;
        const userHistory = await ScanHistory.find({ userId }).sort({ createdAt: -1 });
        res.json(userHistory);
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

// 23. User: Delete Scan History Item
app.delete('/api/user/history/:userId/:id', async (req, res) => {
    try {
        const { userId, id } = req.params;
        await ScanHistory.findOneAndDelete({ _id: id, userId });
        res.json({ success: true });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

// 24. User: Clear All Scan History
app.post('/api/user/history/:userId/clear', async (req, res) => {
    try {
        const userId = req.params.userId;
        await ScanHistory.deleteMany({ userId });
        res.json({ success: true });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

// 25. User: Update Profile
app.put('/api/user/profile/:id', async (req, res) => {
    try {
        const userId = req.params.id;
        const { email, password, name, profilePicture } = req.body;

        const updateData = {};
        if (email) updateData.email = email.toLowerCase();
        if (password) updateData.password = password;
        if (name) updateData.name = name;
        if (profilePicture !== undefined) updateData.profilePicture = profilePicture;

        const updatedUser = await User.findByIdAndUpdate(userId, updateData, { new: true });

        if (!updatedUser) {
            return res.status(404).json({ success: false, message: 'User not found.' });
        }

        await addLog('Profile updated', updatedUser.name);
        const userWithoutPassword = updatedUser.toObject();
        delete userWithoutPassword.password;
        res.json({ success: true, user: userWithoutPassword });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

// 26. Send Message
app.post('/api/chat/send', async (req, res) => {
    try {
        const { senderId, senderName, senderRole, receiverId, receiverName, content } = req.body;
        
        const newMessage = await Message.create({
            senderId,
            senderName,
            senderRole,
            receiverId,
            receiverName,
            content
        });
        
        res.json({ success: true, message: newMessage });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

// 27. Get Messages between two users
app.get('/api/chat/:user1/:user2', async (req, res) => {
    try {
        const { user1, user2 } = req.params;
        
        const messages = await Message.find({
            $or: [
                { senderId: user1, receiverId: user2 },
                { senderId: user2, receiverId: user1 }
            ]
        }).sort({ createdAt: 1 });
        
        res.json(messages);
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

// 28. Get all conversations for admin
app.get('/api/chat/admin/:adminId', async (req, res) => {
    try {
        const adminId = req.params.adminId;
        
        const messages = await Message.find({
            $or: [
                { senderId: adminId },
                { receiverId: adminId }
            ]
        }).sort({ createdAt: -1 });
        
        // Group messages by conversation
        const conversations = {};
        messages.forEach(msg => {
            const otherUserId = msg.senderId === adminId ? msg.receiverId : msg.senderId;
            const otherUserName = msg.senderId === adminId ? msg.receiverName : msg.senderName;
            
            if (!conversations[otherUserId]) {
                conversations[otherUserId] = {
                    userId: otherUserId,
                    userName: otherUserName,
                    lastMessage: msg.content,
                    lastMessageTime: msg.createdAt,
                    unread: msg.receiverId === adminId && !msg.read
                };
            }
        });
        
        res.json(Object.values(conversations));
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

// 29. Mark messages as read
app.put('/api/chat/mark-read/:receiverId/:senderId', async (req, res) => {
    try {
        const { receiverId, senderId } = req.params;
        await Message.updateMany(
            { senderId, receiverId, read: false },
            { read: true }
        );
        res.json({ success: true });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

// --- Start Server ---
connectDB().then(() => {
    app.listen(PORT, () => {
        console.log(`
        ============================================
        SECURITY GUARD BACKEND - ONLINE
        Port: ${PORT}
        Status: OPTIMAL
        ============================================
        `);
    });
});

