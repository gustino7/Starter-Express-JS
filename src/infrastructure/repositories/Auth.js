import Connection from "../../../frameworks/database/postgres/Connection.js";
import { AppError } from "../../../utils/Error.js";

export default class AuthRepository {
  constructor() {
    this.sequelize = Connection.sequelize;
    this.rounds = 12;
  }

  async findByUsername(username) {
    const sqlQuery = `
      SELECT *
      FROM users
      WHERE username = :username
    `;

    const [result] = await this.sequelize.query(sqlQuery, {
      replacements: {
        username: username,
      },
      type: this.sequelize.QueryTypes.SELECT,
    });

    return result;
  }

  async findUserByRefreshToken(refreshToken) {
    const sqlQuery = `
      SELECT 
        id_user,
        username,
        nama
      FROM users
      WHERE token = :refreshToken
    `;

    try {
      const [result] = await this.sequelize.query(sqlQuery, {
        replacements: { refreshToken },
        type: this.sequelize.QueryTypes.SELECT,
      });

      return result;
    } catch (error) {
      console.error("Database error in findUserByRefreshToken:", error);
      throw new AppError("Database query failed", 500);
    }
  }

  async updateRefreshToken(data) {
    const t = await this.sequelize.transaction();
    try {
      const sqlQuery = `
        UPDATE users
        SET token = :refreshToken,
            updated_at = :updated_at
        WHERE id_user = :id_user
      `;
      const result = await this.sequelize.query(sqlQuery, {
        replacements: data,
        transaction: t,
      });
      return result;
    } catch (error) {
      t.rollback();
      console.error("Database error in updateRefreshToken:", error);
      throw new AppError("Failed to update refresh token", 500);
    }
  }

  async saveUser(data) {
    const t = await this.sequelize.transaction();
    try {
      const sqlQuery = `
        INSERT INTO users
            (id_user, nama, username, password, updated_at, created_at)
        VALUES
            (:id_user, :nama, :username, :password, :updated_at, :created_at)
      `
      await this.sequelize.query(sqlQuery, {
        replacements: data,
        transaction: t
      });
      await t.commit();
    } catch (error) {
      await t.rollback();
    }
  }

  async auth(data) {
    const sqlQuery = `
      SELECT * FROM users
      WHERE username = :username
        AND password = :password      
    `;

    const [result] = await this.sequelize.query(sqlQuery, {
      replacements: data,
      type: this.sequelize.QueryTypes.SELECT,
    });

    return result;
  }
}