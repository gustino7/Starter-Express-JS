import dotenv from "dotenv";

dotenv.config();

export default {
  port: parseInt(process.env.PORT) || 1234,
  ip: process.env.HOST || "0.0.0.0",
  postgres: process.env.POSTGRES, // Connection string format
  jwtSecret: process.env.JWT_SECRET,
  
  // ✅ ADDED: Additional useful config
  env: process.env.NODE_ENV || 'development',
  isDevelopment: process.env.NODE_ENV === 'development',
  isProduction: process.env.NODE_ENV === 'production'
};
