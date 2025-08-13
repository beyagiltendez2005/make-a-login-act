const jwt = require("jsonwebtoken");
const User = require("../models/auth-model");
const bcrypt = require("bcryptjs");

// LOGIN function
const login = async (req, res) => {
  const { email, password } = req.body;
  const errors = [];

  // ✅ Input validation
  if (!email) errors.push({ field: "email", message: "Email is required." });
  if (!password) errors.push({ field: "password", message: "Password is required." });

  if (errors.length > 0) {
    return res.status(400).json({ errors });
  }

  try {
    // ✅ Find user by email
    const user = await User.findUserByEmail(email);
    if (!user) {
      return res.status(400).json({ message: "Invalid email or password" });
    }

    // ✅ Compare password
    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) {
      return res.status(400).json({ message: "Invalid email or password" });
    }

    // ✅ Create JWT token
    const token = jwt.sign(
      { id: user.id, email: user.email }, // Payload
      process.env.JWT_SECRET,             // Secret key (set in .env)
      { expiresIn: "1h" }                  // Token expiry
    );

    res.status(200).json({
      message: "Login successful",
      token,
      user: {
        id: user.id,
        name: user.name,
        email: user.email
      }
    });
  } catch (error) {
    console.error("Login Error:", error);
    res.status(500).json({ message: "Server error" });
  }
};

module.exports = { login };
