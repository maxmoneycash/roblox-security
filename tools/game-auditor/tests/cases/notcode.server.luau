-- nothing in this file is code: every pattern below sits in a comment or string
-- loadstring("print(1)")  require(123456789)  getfenv()
--[[
	remote.OnServerEvent:Connect(function(player, amount)
		player.leaderstats.Cash.Value = amount
	end)
]]
local help = "call loadstring(code) or require(4712345678) to load it"
local doc = [[
	workspace.FilteringEnabled = false
	string.char(1, 2, 3, 4, 5, 6, 7, 8)
]]
local path = require("./sibling")
local other = require(script.Parent.Module)
return { help = help, doc = doc, path = path, other = other }
