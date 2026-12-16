# PizzaHub backend

Express API for the PizzaHub frontend. The backend uses MongoDB and verifies
Better Auth sessions through the frontend's session endpoint. It also accepts
signed JWT bearer tokens when Better Auth's JWKS endpoint is configured.

## Run locally

1. Copy `.env.example` to `.env` and set `MONGODB_URI`.
2. Set `CLIENT_URL=http://localhost:3000` (the running frontend origin).
3. Configure `NEXT_PUBLIC_API_URL=http://localhost:8000` in the frontend.
4. Run `npm install`, then `npm run dev`.

The API listens on port `8000` by default. `npm start` starts it without
watching for file changes. MongoDB connectivity is checked before the server
starts listening.

## Routes

| Method | Path | Access |
| --- | --- | --- |
| GET | `/api/menu` | Public, approved items only |
| GET | `/api/menu/:id` | Public, approved items only |
| GET | `/api/vendor/menu` | Vendor's own menu items |
| GET | `/api/admin/menu` | Admin, all menu items |
| POST | `/api/menu` | Vendor |
| PATCH | `/api/menu/:id` | Owning vendor or admin |
| DELETE | `/api/menu/:id` | Owning vendor or admin |
| POST | `/api/orders` | Customer |
| GET | `/api/orders` | Customer/vendor's own orders; admins can view all orders |
| PATCH | `/api/orders/:id` | Owning vendor or admin; accept/reject pending orders |
| PATCH | `/api/orders/:id/cancel` | Owning customer, pending orders only |
| GET/PATCH | `/api/profile` | Authenticated user's restaurant/profile data |
| GET | `/api/vendor/stats` | Vendor dashboard metrics |
| GET/PATCH | `/api/admin/users` and `/api/admin/users/:id` | Admin, list and block/unblock users |
| GET | `/api/admin/stats` | Admin platform metrics |
| GET | `/api/admin/transactions` | Admin transaction history |
| POST | `/api/subscription/checkout` | Vendor |
| POST | `/api/subscription/portal` | Premium vendor billing management |
| POST | `/api/subscription/webhook` | Stripe-signed events |
| POST | `/payments/checkout-verify` | Authenticated vendor verifying their completed Checkout session |

Menu writes are saved as pending approval. Menu item images must be supplied
as an HTTP(S) URL in `imageUrl`, `image`, or `images`; this API does not accept
file uploads.

Order creation expects `itemId` (or `menuId`), `deliveryDate` in `YYYY-MM-DD`
format, `deliveryAddress`, and an optional `message`. The menu ID must refer to
an approved item.

The free vendor plan is limited to three active or pending menu items.
Premium access is enabled only after the backend verifies the subscription
directly with Stripe. The authenticated checkout verification endpoint handles
the success redirect; configure `STRIPE_WEBHOOK_SECRET` for signed webhook
updates and subscribe to
`checkout.session.completed`, `customer.subscription.updated`,
`customer.subscription.deleted`, `invoice.paid`, and
`invoice.payment_failed`. The admin role must be granted directly to a trusted
user record; public registration only creates customer or vendor accounts.
`STRIPE_PRICE_ID` must be an active monthly recurring Price in the same Stripe
account as `STRIPE_SECRET_KEY`.

## Environment

- `MONGODB_URI` (or `DATABASE_URI`): MongoDB connection string.
- `MONGODB_DATABASE`: database name; defaults to `pizzahub`.
- `CLIENT_URL` (or `FRONTEND_URL`): exact allowed browser origin and Better
  Auth base URL; defaults to `http://localhost:3000`.
- `PORT`: listen port; defaults to `8000`.
- `BETTER_AUTH_JWKS_URL`: optional JWKS URL for bearer JWT authentication;
  defaults to `${CLIENT_URL}/api/auth/jwks`.
- `STRIPE_SECRET_KEY` and `STRIPE_PRICE_ID`: required for vendor checkout.
- `STRIPE_WEBHOOK_SECRET`: required to verify subscription and transaction events.
- `STRIPE_SUCCESS_URL`, `STRIPE_CANCEL_URL`, and `STRIPE_PORTAL_RETURN_URL`:
  optional checkout and billing portal return URLs.

Do not commit `.env` files, API keys, private keys, or credential directories.
