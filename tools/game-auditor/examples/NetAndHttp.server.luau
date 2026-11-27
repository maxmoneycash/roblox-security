-- INTENTIONALLY VULNERABLE fixture for game-auditor (AE009/AE010/AE011).
local HttpService = game:GetService("HttpService")

local endpoint = getConfiguredEndpoint()
HttpService:GetAsync(endpoint)                      -- AE009: non-literal URL
HttpService:GetAsync("https://example.com/static")  -- safe: literal URL

local function onAdminCommand(player)
	if player.Name == "TheOwner" then                 -- AE010: authorize by name
		doAdminThing()
	end
end

local car = workspace.Car.PrimaryPart
car:SetNetworkOwner(driver)   -- AE011: client gets physics authority
car:SetNetworkOwner(nil)      -- safe: server keeps authority
