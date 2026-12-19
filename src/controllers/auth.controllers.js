import { User } from "../models/user.models.js";
import jwt from "jsonwebtoken";
const logoutUser = async (req, res) => {
    try {
        // 1. Remove refresh token from database
        await User.findByIdAndUpdate(
            req.user._id,
            {
                $unset: {
                    refreshToken: 1
                }
            },
            {
                new: true
            }
        );

        // 2. Cookie options
        const cookieOptions = {
            httpOnly: true,
            secure: process.env.NODE_ENV === "production",
            sameSite: "lax",
            path: "/"
        };

        // 3. Clear authentication cookies
        return res
            .status(200)
            .clearCookie("accessToken", cookieOptions)
            .clearCookie("refreshToken", cookieOptions)
            .json({
                message: "User logged out successfully"
            });

    } catch (error) {
        return res.status(500).json({
            message: "Logout failed"
        });
    }
};
const refreshAccessToken = async (req, res) => {
    try {
        // 1. Get refresh token from cookies
        const incomingRefreshToken =
            req.cookies?.refreshToken;

        if (!incomingRefreshToken) {
            return res.status(401).json({
                message: "Refresh token is missing"
            });
        }

        // 2. Verify refresh token
        const decodedToken = jwt.verify(
            incomingRefreshToken,
            process.env.REFRESH_TOKEN_SECRET
        );

        // 3. Find user
        const user = await User.findById(decodedToken?._id);

        if (!user) {
            return res.status(401).json({
                message: "Invalid refresh token"
            });
        }

        // 4. Compare database token with incoming token
        if (incomingRefreshToken !== user.refreshToken) {
            return res.status(401).json({
                message: "Refresh token is invalid or reused"
            });
        }

        // 5. Generate new tokens
        const accessToken = user.generateAccessToken();
        const refreshToken = user.generateRefreshToken();

        // 6. Save new refresh token
        user.refreshToken = refreshToken;

        await user.save({ validateBeforeSave: false });

        // 7. Cookie options
        const cookieOptions = {
            httpOnly: true,
            secure: process.env.NODE_ENV === "production",
            sameSite: "lax",
            path: "/"
        };

        // 8. Send new tokens
        return res
            .status(200)
            .cookie("accessToken", accessToken, cookieOptions)
            .cookie("refreshToken", refreshToken, cookieOptions)
            .json({
                message: "Access token refreshed successfully"
            });

    } catch (error) {
        return res.status(401).json({
            message: "Invalid or expired refresh token"
        });
    }
};
const registerUser = async (req, res) => {
    try {
        // 1. Get user details from request body
        const { username, email, password } = req.body;

        // 2. Check whether all fields are provided
        if (!username || !email || !password) {
            return res.status(400).json({
                message: "All fields are required"
            });
        }

        // 3. Normalize user input
        const normalizedUsername = username.trim().toLowerCase();
        const normalizedEmail = email.trim().toLowerCase();

        // 4. Check if user already exists
        const existedUser = await User.findOne({
            $or: [
                { username: normalizedUsername },
                { email: normalizedEmail }
            ]
        });

        if (existedUser) {
            return res.status(409).json({
                message: "User already exists"
            });
        }

        // 5. Create new user
        const user = await User.create({
            username: normalizedUsername,
            email: normalizedEmail,
            password
        });

        // 6. Fetch user without sensitive fields
        const createdUser = await User.findById(user._id)
            .select("-password -refreshToken");

        // 7. Send response
        return res.status(201).json({
            message: "User registered successfully",
            data: createdUser
        });

    } catch (error) {
        console.error("Registration error:", error);

        if (error.code === 11000) {
            return res.status(409).json({
                message: "Username or email already exists"
            });
        }

        return res.status(500).json({
            message: "Something went wrong"
        });
    }
};

export { registerUser };
const loginUser = async (req, res) => {
    try {
        // 1. Get credentials
        const { email, password } = req.body;

        // 2. Validate input
        if (!email || !password) {
            return res.status(400).json({
                message: "Email and password are required"
            });
        }

        // 3. Find user
        const user = await User.findOne({
            email: email.trim().toLowerCase()
        });

        if (!user) {
            return res.status(401).json({
                message: "Invalid email or password"
            });
        }

        // 4. Verify password
        const isPasswordValid =
            await user.isPasswordCorrect(password);

        if (!isPasswordValid) {
            return res.status(401).json({
                message: "Invalid email or password"
            });
        }

        // 5. Generate tokens
        const accessToken = user.generateAccessToken();
        const refreshToken = user.generateRefreshToken();

        // 6. Save refresh token
        user.refreshToken = refreshToken;

        await user.save({ validateBeforeSave: false });

        // 7. Remove sensitive fields
        const loggedInUser = await User.findById(user._id)
            .select("-password -refreshToken");

        // 8. Set cookies
        const cookieOptions = {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/"
};

        // 9. Send response
        return res
            .status(200)
            .cookie("accessToken", accessToken, cookieOptions)
            .cookie("refreshToken", refreshToken, cookieOptions)
            .json({
                message: "User logged in successfully",
                data: {
                    user: loggedInUser
                }
            });

    } catch (error) {
        console.error("Login error:", error);

        return res.status(500).json({
            message: "Something went wrong"
        });
    }
};
const getCurrentUser = async (req, res) => {
    return res.status(200).json({
        message: "Current user fetched successfully",
        data: req.user
    });
};

export {
    registerUser,
    loginUser,
    getCurrentUser,
    refreshAccessToken,
    logoutUser
};