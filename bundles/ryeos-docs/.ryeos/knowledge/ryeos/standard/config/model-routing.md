<!-- ryeos:signed:2026-12-06T11:11:08Z:ba751c66f7296a44895f1cb8d02b89e421dbcf7895eb93f77101c4d789f446ae:Q6J5gVgGpLfTYHLipyNviL6gHHZJaqLCqr32mUjSuLZLYrZtTqJ/2PXv+GCsfqRD544sSJw5+Lcm2fXDMk/KCQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->

---
category: ryeos/standard/config
tags: [config, models, routing, tiers]
version: "1.0.0"
description: Model routing config reference.
---

# Config: ryeos-runtime/model_routing

Invariant: model routing maps abstract directive tiers to concrete provider/model/context-window choices when a directive does not pin an explicit model.

The active standard table routes tiers through the `zen` provider. Directive metadata can override routing only by supplying a coherent explicit provider, model name, and context window.

Routing is resolved before runtime launch and included in the frozen provider snapshot.

## Spend limits and first-run setup

A directive with a finite `limits.spend` runs only on a route whose provider record bounds a request's charge: a signed spend tariff with a non-zero rate on the model's matched profile, a provider-enforced charge cap, or an explicitly free route. On any other route the launch is refused with `hard_spend_bound_ineligible`, and the refusal names the provider and model. The shipped table routes every tier to `zen`, which has no spend tariff, so a finite spend limit is refused on it.

`ryeos setup` writes a signed, setup-managed node route. It routes `general` to the model the person picks and every tier the chosen provider names in its `setup_tiers` (see `ryeos/standard/model-providers`) to that provider. Before saving it shows each tier it will write with its tariff status, the models on that provider with a tariff when the chosen one has none, and the tiers it leaves on a provider without a tariff. It writes only on confirm. A model without a tariff can still be saved; setup says so plainly. Tiers the route does not name keep their bundle routing. `ryeos node doctor` reports in its `default_route_spend` row whether a finite spend limit runs on the `general` route.
