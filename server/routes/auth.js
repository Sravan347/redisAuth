const express = require("express");
const bcrypt = require("bcryptjs");
const { body, validationResult } = require("express-validator");

const User = require("../Models/User");
const loginLimiter = require("../middleware/rateLimitter");
const protect = require("../middleware/authMiddleware");


const router = express.Router();

// REGISTER
router.post(
  "/register",
  [
    body("name").notEmpty().withMessage("Name is required"),
    body("email").isEmail().withMessage("Valid email required"),
    body("password").isLength({ min: 6 }).withMessage("Password must be at least 6 characters"),
  ],
  async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ errors: errors.array() });

    try {
      const { email, password, name } = req.body;
      const existingUser = await User.findOne({ email });
      if (existingUser) return res.status(400).json({ error: "User already exists" });

      const hashedPassword = await bcrypt.hash(password, 10);
      const user = new User({ name, email, password: hashedPassword });
      await user.save();

      res.status(201).json({ message: "User registered", user: { id: user._id, name, email } });
    } catch (err) {
      res.status(500).json({ error: "Server error" });
    }
  }
);

// LOGIN (rate limited)
router.post("/login", loginLimiter, async (req, res) => {
  const { email, password } = req.body;

  const user = await User.findOne({ email });
  if (!user) return res.status(401).json({ error: "Invalid credentials" });

  const isMatch = await bcrypt.compare(password, user.password);
  if (!isMatch) return res.status(401).json({ error: "Invalid credentials" });

  // Create session
  req.session.userId = user._id;

  const { password: _, ...safeUser } = user.toObject();
  res.json({ message: "Login successful", user: safeUser });
});

// LOGOUT
router.post("/logout", (req, res) => {
  req.session.destroy(() => {
    res.clearCookie("connect.sid");
    res.json({ message: "Logged out" });
  });
});

// PROFILE (protected)
router.get("/profile", protect, async (req, res) => {
  const user = await User.findById(req.session.userId).select("-password");
  res.json(user);
});

module.exports = router;
