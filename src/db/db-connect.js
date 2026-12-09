import { PrismaPg } from "@prisma/adapter-pg";
import { PrismaClient } from "../generated/prisma/client.ts";
import { env } from "../config/env.js";
import { userMutations } from "./extensions/index.js";

function createDb() {
  const adapter = new PrismaPg({ connectionString: env.DATABASE_URL });
  return new PrismaClient({ adapter }).$extends(userMutations);
}

export const db =
  env.NODE_ENV === "production"
    ? createDb()
    : (globalThis.prisma ??= createDb());

export default async function connectDB() {
  await db.$queryRaw`SELECT 1`;
  console.log("PostgreSQL connected");
}
