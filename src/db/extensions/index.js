import bcrypt from "bcryptjs";

function normalizeUsername(username) {
  return username.trim().toLowerCase();
}

async function updateUser({ args, query }) {
  const { password, username } = args.data;

  if (typeof password === "string") {
    args.data.password = await bcrypt.hash(password, 10);
  } else if (typeof password?.set === "string") {
    args.data.password = { set: await bcrypt.hash(password.set, 10) };
  }

  if (typeof username === "string") {
    args.data.username = normalizeUsername(username);
  } else if (typeof username?.set === "string") {
    args.data.username = { set: normalizeUsername(username.set) };
  }

  return query(args);
}

export const userMutations = {
  query: {
    user: {
      async create({ args, query }) {
        const { password, username, googleId, githubId } = args.data;

        if (typeof password === "string") {
          args.data.password = await bcrypt.hash(password, 10);
        }

        if (googleId || githubId) {
          args.data.isEmailVerified = true;
        }

        if (typeof username === "string") {
          args.data.username = normalizeUsername(username);
        }

        return query(args);
      },
      update: updateUser,
      updateMany: updateUser,
      updateManyAndReturn: updateUser,
    },
  },
};
