const User = require("../model/signupModel"); // avoid naming conflict
const jwt = require("jsonwebtoken");
const nodemailer = require("nodemailer");
require("dotenv").config();

const { setUser } = require("../services/auth");
const bcrypt = require("bcryptjs");
const { configDotenv } = require("dotenv");
const fs = require("fs");
const path = require("path");
const logger = require("../services/log");
const { error } = require("console");

function generateOTP() {
  return Math.floor(1000 + Math.random() * 9000).toString();
}

async function handleUserSignup(req, res) {
  try {
    const salt = bcrypt.genSaltSync(10);
    const password = bcrypt.hashSync(req.body.password, salt);
    console.log(salt, password);

    const { username, email } = req.body;
    const profilePic = req.file.buffer.toString("base64");
    const originalName = req.file.originalname;

    if (!username || !password || !email || !profilePic) {
      return res.render("signup", { error: "All fields are required" });
    }

    // check for existing user
    const user = await User.findOne({ $or: [{ username }, { email }] });
    if (user) {
      return res.render("signup", {
        error: "Username or Email already exists",
      });
    }

    const transporter = nodemailer.createTransport({
      host: "smtp.gmail.com",
      port: 465,
      secure: true, // true for 465, false for other ports
      auth: {
        user: process.env.EMAIL_USER, // generated ethereal user
        pass: process.env.EMAIL_PASS, // generated ethereal password
      },
    });
    const OTP = generateOTP();
    console.log(OTP);

    const info = await transporter.sendMail({
      from: process.env.EMAIL_USER, // sender address
      to: email, // list of receivers
      subject: " OTP for Password Reset", // Subject line
      text: `Your OTP is ${OTP}`, // plain text body
    });
    const hashedOTP = bcrypt.hashSync(OTP, 10);
    const otpToken = jwt.sign(
      { username, email, password, profilePic, originalName, hashedOTP },
      process.env.JWT_SECRET,
      { expiresIn: "10m" }
    );
    res.render("validateSignupOtp", { otpToken: otpToken, email, error: null });
  } catch (error) {
    getLogger.error("Error occurred during signup:", error.message);
    res.render("signup", { error: "Internal Server Error" });
  }
}

async function validateSignupOtp(req, res) {
  try {
    let decodedToken;
    const { signupOtp, otpToken } = req.body;
    console.log(otpToken, signupOtp);

    if (!signupOtp || !otpToken) {
      return res.render("validateSignupOtp", {
        error: "All fields are required",
        email: req.body.email,
        otpToken: otpToken,
      });
    }
    // create uploads directory if not exists
    const uploadDir = path.join(__dirname, "../uploads"); // replace 'myFolder' with your folder name

    // Check if folder exists
    if (!fs.existsSync(uploadDir)) {
      // Create folder if not exists
      fs.mkdirSync(uploadDir, { recursive: true });
      console.log("Folder created:", uploadDir);
    } else {
      console.log("Folder already exists:", uploadDir);
    }

    try {
      decodedToken = jwt.verify(otpToken, process.env.JWT_SECRET);
      const isOtpValid = await bcrypt.compare(
        signupOtp,
        decodedToken.hashedOTP
      );
      console.log(isOtpValid);
      if (!isOtpValid) {
        return res.render("validateSignupOtp", {
          error: "Invalid OTP",
          email: req.body.email,
          otpToken: otpToken,
        });
      }

      const filename = Date.now() + decodedToken.originalName;
      console.log(filename);

      const filePath = path.join(uploadDir, filename);
      fs.writeFileSync(
        filePath,
        Buffer.from(decodedToken.profilePic, "base64")
      );

      await User.create({
        username: decodedToken.username,
        password: decodedToken.password,
        email: decodedToken.email,
        role: decodedToken.role,
        profilePic: filename,
      });
      return res.render("login", {
        message: "User registered successfully!",
        error: null,
      });
    } catch (err) {
      console.log(err);
      return res.render("validateSignupOtp", {
        error: "Invalid or expired token",
        email: req.body.email, // Pass email from the form body
        otpToken: otpToken,
      });
    }
  } catch (error) {
    logger.error("Error occurred during login:", error.message);
    res.render("signup", {
      error: "Internal Server Error! Please Sign Up again",
    });
  }
}

async function handleUserLogin(req, res) {
  const { username, password } = req.body;

  const user = await User.findOne({ username });

  if (!user || !bcrypt.compareSync(password, user.password))
    return res.render("login", {
      error: "Invalid Username or Password",
      message: null,
    });

  const token = setUser(user);
  res.cookie("uid", token);

  return res.redirect("/");
  // return res.json({token});
}

const handleForgotPassword = async (req, res) => {
  const { email } = req.body;
  console.log(email);
  if (!email) {
    return res.render("forgotpassword");
  }
  const user = await User.findOne({ email });
  if (!user) {
    return res.render("forgotpassword");
  }

  // console.log(user);
  // Create a test account or replace with real credentials.
  const transporter = nodemailer.createTransport({
    host: "smtp.gmail.com",
    port: 465,
    secure: true, // true for 465, false for other ports
    auth: {
      user: process.env.EMAIL_USER, // generated ethereal user
      pass: process.env.EMAIL_PASS, // generated ethereal password
    },
  });
  const OTP = generateOTP();
  user.passwordResetToken = OTP;
  user.passwordResetExpires = Date.now() + 10 * 60 * 1000;
  await user.save();

  const info = await transporter.sendMail({
    from: process.env.EMAIL_USER, // sender address
    to: user.email, // list of receivers
    subject: " OTP for Password Reset", // Subject line
    text: `Your OTP is ${OTP}`, // plain text body
  });
  console.log(OTP);

  return res.render("verifyotp", { email: user.email });
};
const handleVerifyOTP = async (req, res) => {
  const { email, otp } = req.body;
  if (!otp) {
    return res.render("verifyotp", { error: "OTP is required" });
  }
  // Here, you would typically verify the OTP against what was sent/stored

  const user = await User.findOne({
    email,
    passwordResetToken: otp,
    passwordResetExpires: { $gt: Date.now() },
  });

  if (!user) {
    return res.render("verifyotp", { error: "OTP Invalid or Expired" });
  }
  const authToken = jwt.sign({ id: user._id }, process.env.JWT_SECRET, {
    expiresIn: "15m",
  });
  console.log(authToken);
  return res.render("resetpassword", { authToken: authToken });
};
const handleResetPassword = async (req, res) => {
  const { newPassword, confirmPassword, authToken } = req.body;
  console.log(newPassword, confirmPassword, authToken);
  if (!newPassword || !confirmPassword || !authToken) {
    return res.render("resetpassword", { error: "All fields are required" });
  }
  if (newPassword !== confirmPassword) {
    return res.render("resetpassword", { error: "Passwords do not match" });
  }
  let decodedToken;
  try {
    decodedToken = jwt.verify(authToken, process.env.JWT_SECRET);
  } catch (err) {
    return res.render("resetpassword", { error: "Invalid or expired token" });
  }

  // Update the user's password in the database
  const salt = bcrypt.genSaltSync(10);
  const hashedPassword = bcrypt.hashSync(newPassword, salt);
  await User.findOneAndUpdate(
    { _id: decodedToken.id },
    { password: hashedPassword },
    { passwordResetToken: null },
    { passwordResetExpires: null }
  );

  return res.redirect("/login");
};

module.exports = {
  handleUserSignup,
  handleUserLogin,
  handleForgotPassword,
  handleVerifyOTP,
  handleResetPassword,
  validateSignupOtp,
};
