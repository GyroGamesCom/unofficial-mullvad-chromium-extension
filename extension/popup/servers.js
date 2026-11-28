/**
 * Relay list: loading it and filling the exit / entry location selects.
 */

import { $, showError } from "./dom.js";
import { send } from "./rpc.js";
import { busy, servers, setServers, state } from "./store.js";

function currentSearch() {
  return ($("serverSearch").value || "").trim().toLowerCase();
}

export function buildCountryOptions() {
  const select = $("countrySelect");
  const selected = select.value;
  const desired =
    selected && selected !== "auto"
      ? selected
      : (state && state.location && state.location.country) || "auto";
  const query = currentSearch();
  select.innerHTML = "";

  const auto = document.createElement("option");
  auto.value = "auto";
  auto.textContent = state.settings.preferLocal
    ? "Automatic (nearest local server)"
    : "Automatic (nearest fast relay)";
  select.appendChild(auto);

  for (const country of (servers && servers.countries) || []) {
    const haystack = (country.name + " " + country.code).toLowerCase();
    if (query && !haystack.includes(query)) continue;
    const option = document.createElement("option");
    option.value = country.code;
    option.textContent = `${country.name} (${country.relay_count})`;
    select.appendChild(option);
  }

  if ([...select.options].some((option) => option.value === desired)) {
    select.value = desired;
  } else {
    select.value = "auto";
  }
  populateCities();
}

export function populateCities() {
  const countryCode = $("countrySelect").value;
  const citySelect = $("citySelect");
  const selected = citySelect.value;
  const desired =
    selected && selected !== "auto"
      ? selected
      : (state && state.location && state.location.city) || "auto";
  const query = currentSearch();
  citySelect.innerHTML = "";

  const auto = document.createElement("option");
  auto.value = "auto";
  auto.textContent = "Automatic";
  citySelect.appendChild(auto);

  if (countryCode !== "auto" && servers) {
    const country = servers.countries.find((item) => item.code === countryCode);
    for (const city of (country && country.cities) || []) {
      if (query && !city.name.toLowerCase().includes(query) && !city.code.includes(query)) {
        continue;
      }
      const option = document.createElement("option");
      option.value = city.code;
      option.textContent = `${city.name} (${city.relay_count})`;
      citySelect.appendChild(option);
    }
  }

  if ([...citySelect.options].some((option) => option.value === desired)) {
    citySelect.value = desired;
  } else {
    citySelect.value = "auto";
  }
  citySelect.disabled = busy || countryCode === "auto";
}

export function buildEntryCountryOptions() {
  const select = $("entryCountrySelect");
  const desired =
    (state && state.settings && state.settings.entryCountry) ||
    select.value ||
    "auto";
  const query = currentSearch();
  select.innerHTML = "";

  const auto = document.createElement("option");
  auto.value = "auto";
  auto.textContent = state.settings.preferLocal
    ? "Automatic (nearest local relay)"
    : "Automatic (nearest fast relay)";
  select.appendChild(auto);

  for (const country of (servers && servers.countries) || []) {
    const haystack = (country.name + " " + country.code).toLowerCase();
    if (query && !haystack.includes(query)) continue;
    const option = document.createElement("option");
    option.value = country.code;
    option.textContent = `${country.name} (${country.relay_count})`;
    select.appendChild(option);
  }

  select.value = [...select.options].some((option) => option.value === desired)
    ? desired
    : "auto";
  populateEntryCities();
}

export function populateEntryCities() {
  const countryCode = $("entryCountrySelect").value;
  const citySelect = $("entryCitySelect");
  const desired =
    (state && state.settings && state.settings.entryCity) ||
    citySelect.value ||
    "auto";
  const query = currentSearch();
  citySelect.innerHTML = "";

  const auto = document.createElement("option");
  auto.value = "auto";
  auto.textContent = "Automatic";
  citySelect.appendChild(auto);

  if (countryCode !== "auto" && servers) {
    const country = servers.countries.find((item) => item.code === countryCode);
    for (const city of (country && country.cities) || []) {
      if (
        query &&
        !city.name.toLowerCase().includes(query) &&
        !city.code.includes(query)
      ) {
        continue;
      }
      const option = document.createElement("option");
      option.value = city.code;
      option.textContent = `${city.name} (${city.relay_count})`;
      citySelect.appendChild(option);
    }
  }

  if ([...citySelect.options].some((option) => option.value === desired)) {
    citySelect.value = desired;
  } else {
    citySelect.value = "auto";
  }
  citySelect.disabled = busy || countryCode === "auto";
}

export async function loadServers(refresh = false) {
  if (!state || !state.account) return;
  $("refreshServers").disabled = true;
  try {
    const response = await send("servers", { refresh });
    setServers(response.servers);
    const countrySelect = $("countrySelect");
    const citySelect = $("citySelect");
    const savedCountry = (state.location && state.location.country) || "auto";
    const savedCity = (state.location && state.location.city) || "auto";
    if (countrySelect.value === "auto" && savedCountry !== "auto") {
      countrySelect.value = savedCountry;
    }
    if (citySelect.value === "auto" && savedCity !== "auto") {
      citySelect.value = savedCity;
    }
    buildCountryOptions();
    buildEntryCountryOptions();
    showError(null);
  } catch (error) {
    showError("Could not load the Mullvad relay list: " + error.message);
  } finally {
    $("refreshServers").disabled = busy;
  }
}
