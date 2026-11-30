// The tricky page's moving parts: the late form, the shadow DOM sign-in and the field that
// becomes a password field.
setTimeout(() => {
  const box = document.getElementById("late");
  document.getElementById("late-wait").remove();
  const form = document.createElement("form");
  form.method = "post";
  form.action = "/login";
  form.innerHTML = `
    <label>Email <input type="email" name="email" autocomplete="username"></label>
    <label>Password <input type="password" name="password" autocomplete="current-password"></label>
    <button>Sign in</button>`;
  box.append(form);
}, 3000);

class SignInBox extends HTMLElement {
  constructor() {
    super();
    const root = this.attachShadow({ mode: "open" });
    root.innerHTML = `
      <link rel="stylesheet" href="/style.css">
      <form method="post" action="/login">
        <label>Username <input type="text" name="username" autocomplete="username"></label>
        <label>Password <input type="password" name="password" autocomplete="current-password"></label>
        <button>Sign in</button>
      </form>`;
  }
}
customElements.define("sign-in-box", SignInBox);

const morph = document.getElementById("morph");
morph.addEventListener("focus", () => {
  morph.type = "password";
  morph.autocomplete = "current-password";
});
