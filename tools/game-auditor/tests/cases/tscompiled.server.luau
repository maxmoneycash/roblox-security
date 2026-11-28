-- shape of roblox-ts output: guards are assigned to temporaries
local Remotes = game:GetService("ReplicatedStorage").Remotes
local store = {}

Remotes.Save.OnServerEvent:Connect(function(p, k, v)
	local _k = k
	local _condition = not (type(_k) == "string")
	if not _condition then
		local _v = v
		_condition = not (type(_v) == "string")
		if not _condition then
			_condition = #k > 64 or #v > 60000
		end
	end
	if _condition then
		return nil
	end
	store[p][k] = v
end)
