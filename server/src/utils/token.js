import jwt from "jsonwebtoken";

export const getToken = async (user) => {
  try {
    const token = jwt.sign(
      {
        id: user._id,
        role: user.role,
        email: user.email,
        userName: user.userName,
      },
      process.env.CLIENT_SECRET_KEY,
      { expiresIn: "120m" }
    );
    return token;
  } catch (error) {
    console.log(error);
    return null;
  }
};
