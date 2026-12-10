try {
  if (sessionStorage.getItem("agy_session_booted") === "1") {
    document.documentElement.classList.add("agy-booted");
  }
} catch (e) {}
