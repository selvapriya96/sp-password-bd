import express from 'express';
import { forgotPassword, resetPassword, signup } from '../controllers/authController.js';
import User from '../models/User.js';
import bcrypt from 'bcryptjs';

const router = express.Router();
router.post('/signup', signup);

router.post('/forgot-password', forgotPassword);


router.post('/reset-password/:token', resetPassword);


router.post('/login', async (req, res) => {
  const { email, password } = req.body;
  const user = await User.findOne({ email });
  if (!user) return res.status(400).json({ message: 'User not found' });

  const isMatch = await bcrypt.compare(password, user.password);
  if (!isMatch) return res.status(400).json({ message: 'Incorrect password' });

  res.json({ message: 'Login successful' });
});

export default router;
