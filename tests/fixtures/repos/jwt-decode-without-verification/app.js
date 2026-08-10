const jwt = require("jsonwebtoken");

function currentUser(request) {
  const token = request.headers.authorization.slice(7);
  return jwt.decode(token);
}

module.exports = { currentUser };
