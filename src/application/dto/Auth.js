import z from "zod";

export class AuthDTO {
  static CreateUser = z.object({
    nama: z.string().min(5),
    username: z.string().min(6),
    password: z.string().min(6).regex(/^(?=.*[A-Za-z])(?=.*\d)[A-Za-z\d]+$/, "Password harus mengandung huruf dan angka"),
  });

  static LoginUser = z.object({
    username: z.string().min(6),
    password: z.string().min(6),
  });
}