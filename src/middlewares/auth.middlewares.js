import jwt from "jsonwebtoken";
import { User } from "../models/user.models.js";

const verifyJWT = async (req, res, next) => {
    try {
        // 1. Get token from cookies or Authorization header
        const token =
            req.cookies?.accessToken ||
            req.header("Authorization")?.replace("Bearer ", "");

        // 2. Check if token exists
        if (!token) {
            return res.status(401).json({
                message: "Unauthorized request"
            });
        }

        // 3. Verify token
        const decodedToken = jwt.verify(
            token,
            process.env.ACCESS_TOKEN_SECRET
        );

        // 4. Find user in database
        const user = await User.findById(decodedToken?._id)
            .select("-password -refreshToken");

        if (!user) {
            return res.status(401).json({
                message: "Invalid access token"
            });
        }

        // 5. Attach user to request
        req.user = user;

        // 6. Continue to next middleware/controller
        next();

    } catch (error) {
        return res.status(401).json({
            message: "Invalid or expired access token"
        });
    }
};

export { verifyJWT };