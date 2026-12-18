// Synthetic test fixture with intentional issues (non-real dummy values)
const awsKey = "AKIAIOSFODNN7EXAMPLE9";
const dbUrl = "postgres://admin:S3cr3tP4ssw0rd99@db.internal.local:5432/app";
// Placeholder below must NOT be flagged:
const placeholderKey = "YOUR_API_KEY_EXAMPLE_PLACEHOLDER";

export function riskyHandler(userInput: string, userPassword: string, mode: number) {
  console.log("Debug login:", userPassword);
  localStorage.setItem("auth_token", userPassword);
  window.addEventListener("resize", () => {});
  const query = `SELECT * FROM users WHERE name = '${userInput}'`;
  const endpoint = "http://api.insecure-example.com/v1/users";

  try {
    eval(userInput);
  } catch (e) {}

  if (mode > 0) {
    if (mode > 1) {
      if (mode > 2) {
        if (mode > 3) {
          if (mode > 4) {
            return query + endpoint + awsKey + dbUrl + placeholderKey;
          }
        }
      }
    }
  }
  return "";
}
