/**
 * ShopKart frontend interactions (search, category filter, cart drawer, simulated login).
 * Purely client-side UI state; no payments, sessions, or password storage.
 */

(function () {
  const cart = new Map();

  const productGrid = document.getElementById("product-grid");
  const searchInput = document.getElementById("search-input");
  const categoryButtons = document.querySelectorAll("[data-category]");
  const resultsCount = document.getElementById("results-count");
  const emptyState = document.getElementById("empty-state");

  const cartTrigger = document.getElementById("cart-trigger");
  const cartDrawer = document.getElementById("cart-drawer");
  const drawerBackdrop = document.getElementById("drawer-backdrop");
  const closeCartBtn = document.getElementById("close-cart-btn");
  const clearCartBtn = document.getElementById("clear-cart-btn");
  const cartItemsEl = document.getElementById("cart-items");
  const cartCountEl = document.getElementById("cart-count");
  const cartSubtotalEl = document.getElementById("cart-subtotal");
  const toastEl = document.getElementById("toast");

  const loginForm = document.getElementById("login-form");
  const loginStatus = document.getElementById("login-status");

  let activeCategory = "all";
  let searchTimer = null;

  function showToast(message) {
    if (!toastEl) return;
    toastEl.textContent = message;
    toastEl.classList.add("visible");
    window.clearTimeout(toastEl._hideTimer);
    toastEl._hideTimer = window.setTimeout(() => {
      toastEl.classList.remove("visible");
    }, 2200);
  }

  function escapeHtml(value) {
    const div = document.createElement("div");
    div.textContent = String(value);
    return div.innerHTML;
  }

  function formatPrice(amount) {
    return `$${Number(amount).toFixed(2)}`;
  }

  function openCart() {
    if (!cartDrawer || !drawerBackdrop) return;
    cartDrawer.classList.add("open");
    drawerBackdrop.classList.add("open");
  }

  function closeCart() {
    if (!cartDrawer || !drawerBackdrop) return;
    cartDrawer.classList.remove("open");
    drawerBackdrop.classList.remove("open");
  }

  function renderCart() {
    if (!cartItemsEl || !cartCountEl || !cartSubtotalEl) return;

    let totalItems = 0;
    let subtotal = 0;
    cartItemsEl.innerHTML = "";

    if (cart.size === 0) {
      cartItemsEl.innerHTML =
        '<p class="demo-note">Your demo cart is empty. Add products from the catalog.</p>';
      cartCountEl.textContent = "0";
      cartSubtotalEl.textContent = "$0.00";
      return;
    }

    cart.forEach((item) => {
      totalItems += item.qty;
      subtotal += item.price * item.qty;

      const row = document.createElement("div");
      row.className = "cart-item";
      row.innerHTML = `
        <div class="cart-item-info">
          <h4>${escapeHtml(item.name)}</h4>
          <span>${formatPrice(item.price)} each</span>
        </div>
        <div class="cart-qty">
          <button type="button" aria-label="Decrease quantity" data-cart-action="dec" data-id="${item.id}">-</button>
          <span>${item.qty}</span>
          <button type="button" aria-label="Increase quantity" data-cart-action="inc" data-id="${item.id}">+</button>
        </div>
      `;
      cartItemsEl.appendChild(row);
    });

    cartCountEl.textContent = String(totalItems);
    cartSubtotalEl.textContent = formatPrice(subtotal);
  }

  function addToCart(id, name, price) {
    const existing = cart.get(id);
    if (existing) {
      existing.qty += 1;
    } else {
      cart.set(id, { id, name, price: Number(price), qty: 1 });
    }
    renderCart();
    showToast(`Added "${name}" to cart`);
  }

  function renderProducts(products) {
    if (!productGrid) return;
    productGrid.innerHTML = "";

    if (resultsCount) {
      resultsCount.textContent = `${products.length} product${products.length === 1 ? "" : "s"} shown`;
    }

    if (products.length === 0) {
      if (emptyState) emptyState.hidden = false;
      return;
    }

    if (emptyState) emptyState.hidden = true;

    products.forEach((product) => {
      const card = document.createElement("article");
      card.className = "product-card";
      const badgeHtml = product.badge
        ? `<span class="product-badge">${escapeHtml(product.badge)}</span>`
        : "";

      card.innerHTML = `
        <div class="product-media">
          <img src="${escapeHtml(product.image)}" alt="${escapeHtml(product.name)}" loading="lazy" />
          ${badgeHtml}
        </div>
        <div class="product-body">
          <div class="product-meta">
            <span class="product-category">${escapeHtml(product.category)}</span>
            <span>&#9733; ${Number(product.rating).toFixed(1)} &middot; ${product.stock} in stock</span>
          </div>
          <h3 class="product-title">${escapeHtml(product.name)}</h3>
          <p class="product-desc">${escapeHtml(product.description)}</p>
          <div class="product-footer">
            <span class="product-price">${formatPrice(product.price)}</span>
            <button
              type="button"
              class="btn btn-primary add-to-cart-btn"
              data-product-id="${product.id}"
              data-product-name="${escapeHtml(product.name)}"
              data-product-price="${product.price}"
            >
              Add to Cart
            </button>
          </div>
        </div>
      `;
      productGrid.appendChild(card);
    });
  }

  async function fetchFilteredProducts() {
    if (!productGrid) return;
    const params = new URLSearchParams();
    const query = searchInput ? searchInput.value.trim() : "";

    if (query) params.set("q", query);
    if (activeCategory && activeCategory !== "all") {
      params.set("category", activeCategory);
    }

    try {
      const response = await fetch(`/api/products?${params.toString()}`);
      if (!response.ok) {
        throw new Error("Could not load products");
      }
      const data = await response.json();
      renderProducts(data.products || []);
    } catch (_err) {
      showToast("Unable to filter products right now.");
    }
  }

  if (productGrid) {
    productGrid.addEventListener("click", (event) => {
      const btn = event.target.closest(".add-to-cart-btn");
      if (!btn) return;
      addToCart(
        Number(btn.dataset.productId),
        btn.dataset.productName,
        Number(btn.dataset.productPrice)
      );
    });
  }

  if (searchInput) {
    searchInput.addEventListener("input", () => {
      window.clearTimeout(searchTimer);
      searchTimer = window.setTimeout(fetchFilteredProducts, 180);
    });
  }

  categoryButtons.forEach((pill) => {
    pill.addEventListener("click", () => {
      categoryButtons.forEach((p) => p.classList.remove("active"));
      pill.classList.add("active");
      activeCategory = pill.dataset.category || "all";
      fetchFilteredProducts();
    });
  });

  if (cartTrigger) cartTrigger.addEventListener("click", openCart);
  if (closeCartBtn) closeCartBtn.addEventListener("click", closeCart);
  if (drawerBackdrop) drawerBackdrop.addEventListener("click", closeCart);

  if (clearCartBtn) {
    clearCartBtn.addEventListener("click", () => {
      cart.clear();
      renderCart();
      showToast("Demo cart cleared");
    });
  }

  if (cartItemsEl) {
    cartItemsEl.addEventListener("click", (event) => {
      const btn = event.target.closest("[data-cart-action]");
      if (!btn) return;
      const id = Number(btn.dataset.id);
      const item = cart.get(id);
      if (!item) return;

      if (btn.dataset.cartAction === "inc") {
        item.qty += 1;
      } else if (btn.dataset.cartAction === "dec") {
        item.qty -= 1;
        if (item.qty <= 0) cart.delete(id);
      }
      renderCart();
    });
  }

  if (loginForm && loginStatus) {
    loginForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      const emailInput = document.getElementById("email");
      const passwordInput = document.getElementById("password");
      const submitBtn = document.getElementById("login-submit-btn");

      const email = emailInput ? emailInput.value.trim() : "";
      const password = passwordInput ? passwordInput.value : "";

      loginStatus.className = "status-box";
      loginStatus.textContent = "";

      if (submitBtn) submitBtn.disabled = true;

      try {
        const response = await fetch("/api/login", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ email, password }),
        });

        const data = await response.json();

        if (!response.ok) {
          loginStatus.className = "status-box visible error";
          loginStatus.textContent =
            data.error || data.detail || "Login validation failed.";
        } else {
          loginStatus.className = "status-box visible success";
          loginStatus.textContent = data.message || "Simulated login complete.";
        }
      } catch (_err) {
        loginStatus.className = "status-box visible error";
        loginStatus.textContent = "Network error while contacting /api/login.";
      } finally {
        // Clear password field immediately; never store or log it.
        if (passwordInput) passwordInput.value = "";
        if (submitBtn) submitBtn.disabled = false;
      }
    });
  }

  renderCart();
})();
