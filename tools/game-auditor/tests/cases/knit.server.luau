local Knit = require(game.ReplicatedStorage.Packages.Knit)
local ShopService = Knit.CreateService({ Name = "ShopService", Client = {} })

function ShopService.Client:Refund(player, amount)
	player.leaderstats.Coins.Value += amount --> AE001
end

function ShopService.Client:Equip(player, slot)
	if slot ~= "Primary" and slot ~= "Secondary" then return end
	player:SetAttribute("Slot", slot)
end

return ShopService
