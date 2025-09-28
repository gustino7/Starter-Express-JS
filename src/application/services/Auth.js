import AuthRepository from "../../infrastructure/repositories/Auth.js";
import bcrypt from "bcrypt";
import { v4 as uuidv4 } from "uuid";
import TimeHelper from "../../../utils/TimeHelper.js";
import { AppError } from "../../../utils/Error.js";
import JWTService from "../../../frameworks/services/JwtService.js";

export default class AuthService {
  constructor() {
    this.repository = new AuthRepository();
    this.jwtService = new JWTService();
  }

  async register(data) {
    const username = data.username;
    const existingUser = await this.repository.findByUsername(username);

    if (existingUser.length === 0) {
      data.id_user = uuidv4();
      data.password = await bcrypt.hash(data.password, this.rounds);
      data.updated_at = TimeHelper.formatForDatabase();
      data.created_at = TimeHelper.formatForDatabase();

      const result = await this.repository.saveUser(data);
      return result;
    } else {
      throw new AppError("Username already exists", 409);
    }
  }

  async login(data) {
    const { username, password } = data;

    try {
      const user = await this.repository.findByUsername(username);

      if (!user) {
        throw new AppError("Invalid username or password", 401);
      }

      const isPasswordValid = await bcrypt.compare(password, user.password);

      if (!isPasswordValid) {
        throw new AppError("Invalid username or password", 401);
      }

      // Payload untuk JWT (tanpa sensitive data)
      const payload = {
        id_user: user.id_user,
        nama: user.nama,
        username: user.username
      };
      
      // Generate tokens
      const accessToken = await this.jwtService.createAccessToken(payload);
      const refreshToken = await this.jwtService.createRefreshToken(payload);

      // Validasi token berhasil dibuat
      if (!refreshToken || !accessToken) {
        throw new AppError("Failed to generate authentication tokens", 500);
      }

      // Update refresh token di database
      try {
        data.updated_at = TimeHelper.formatForDatabase();
        data.id_user = user.id_user;
        data.refreshToken = refreshToken;
        
        await this.repository.updateRefreshToken(data);
      } catch (error) {
        console.error("Failed to update refresh token:", error);
        throw new AppError("Failed to save refresh token", 500);
      }

      return {
        accessToken,
        refreshToken,
        user: {
          id_user: user.id_user,
          nama: user.nama,
          username: user.username
        },
      };
    } catch (error) {
      if (error instanceof AppError) {
        throw error;
      }
      console.error("Login error:", error);
      throw new AppError(`Authentication failed: ${error.message}`, 500);
    }
  }

  async refreshAccessToken(refreshToken) {
    if (!refreshToken) {
      throw new AppError("Refresh token is required", 400);
    }

    try {
      // Verify refresh token
      const decoded = await this.jwtService.verifyRefreshToken(refreshToken);

      // Check if refresh token exists in database
      const user = await this.repository.findUserByRefreshToken(refreshToken);
      if (!user) {
        throw new AppError("Invalid refresh token", 401);
      }

      // Generate new access token
      const payload = {
        id_user: user.id_user,
        username: user.username,
        nama: user.nama
      };

      const newAccessToken = await this.jwtService.createAccessToken(payload);

      return {
        accessToken: newAccessToken,
        user: {
          nama: user.nama,
          username: user.username,
        }
      };
    } catch (error) {
      if (error instanceof AppError) {
        throw error;
      }
      throw new AppError("Invalid or expired refresh token", 401);
    }
  }

  async logout(id_user) {
    try {
      data.updated_at = TimeHelper.formatForDatabase();
      data.id_user = id_user;
      data.refreshToken = null;
      await this.repository.updateRefreshToken(data);
      return { message: "Logged out successfully" };
    } catch (error) {
      console.error("Logout error:", error);
      throw new AppError("Failed to logout", 500);
    }
  }
}