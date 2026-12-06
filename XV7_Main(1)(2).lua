-- by XV7 | NEE-Style Dark Panel + Key System + Aim Lock + Wall Check + No Recoil + ESP + Movement + FOV
local Players = game:GetService("Players")
local RunService = game:GetService("RunService")
local UserInputService = game:GetService("UserInputService")
local CoreGui = game:GetService("CoreGui")
local HttpService = game:GetService("HttpService")

local function isCallable(v)
	local t = type(v)
	if t == "function" then return true end
	if t == "userdata" then
		local mt = getmetatable(v)
		if mt and rawget(mt, "__call") ~= nil then return true end
	end
	return false
end

local function isEnvCompromised()
	local okP = pcall(function() return Players.GetPlayers(Players) end)
	local okE = pcall(function() return HttpService:JSONEncode({ ok = true }) end)
	local okD, dec = pcall(function() return HttpService:JSONDecode('{"ok":true}') end)
	if not (isCallable(Players.GetPlayers) or okP) then return true end
	if not ((isCallable(HttpService.JSONEncode) or okE) and (isCallable(HttpService.JSONDecode) or okD)) then return true end
	if okD and type(dec) == "table" and dec.ok == true then
		return false
	end
	return not (okP and okE and okD)
end

if isEnvCompromised() then return end

local function bxor32(a, b)
	a = a % 4294967296
	b = b % 4294967296
	local res = 0
	local bitVal = 1
	for _ = 1, 32 do
		if a == 0 and b == 0 then break end
		local ba = a % 2
		local bb = b % 2
		if ba ~= bb then
			res = res + bitVal
		end
		a = (a - ba) / 2
		b = (b - bb) / 2
		bitVal = bitVal * 2
	end
	return res
end

local function rshift32(a, shift)
	a = a % 4294967296
	shift = math.floor(shift or 0)
	if shift <= 0 then return a end
	if shift >= 32 then return 0 end
	return math.floor(a / (2 ^ shift))
end

local function mul32(a, b)
	a = a % 4294967296
	b = b % 4294967296
	local aHi = math.floor(a / 65536)
	local aLo = a % 65536
	local bHi = math.floor(b / 65536)
	local bLo = b % 65536
	local lo = aLo * bLo
	local mid1 = (aLo * bHi) % 65536
	local mid2 = (aHi * bLo) % 65536
	local mid = (mid1 + mid2) % 65536
	return (lo + mid * 65536) % 4294967296
end

local function add32(a, b)
	return ((a % 4294967296) + (b % 4294967296)) % 4294967296
end

local function bxor8(a, b)
	return bxor32((a or 0) % 256, (b or 0) % 256)
end

local function xcryptBytes(bytesTbl, seed)
	if type(bytesTbl) ~= "table" then return "" end
	local kLen = 6
	local sVal = (seed or 73) % 251
	local out = table.create(#bytesTbl)
	for i = 1, #bytesTbl do
		local k = ((sVal + ((i * 29) % 251) + (((i % kLen) * 19) % 251)) % 251) + 1
		out[i] = string.char(bxor8(bytesTbl[i], k))
	end
	local s = table.concat(out)
	table.clear(out)
	return s
end

local function makeCipherTable(str, seed)
	local t = {}
	local kLen = 6
	local sVal = (seed or 73) % 251
	for i = 1, #str do
		local k = ((sVal + ((i * 29) % 251) + (((i % kLen) * 19) % 251)) % 251) + 1
		t[i] = bxor8(string.byte(str, i), k)
	end
	return t
end

local STR = {
	badKey     = { makeCipherTable("المفتاح غير صحيح.", 41), 41 },
	expired    = { makeCipherTable("انتهت مدة الشهر وتم حذف الكود.", 53), 53 },
	otherAcc   = { makeCipherTable("هذا المفتاح مرتبط بحساب آخر.", 67), 67 },
	usedOnce   = { makeCipherTable("تم استخدام هذا المفتاح مسبقاً.", 79), 79 },
	activated  = { makeCipherTable("تم التفعيل لمدة شهر على هذا الحساب.", 83), 83 },
	relogged   = { makeCipherTable("تم التحقق بنجاح لحسابك (صالح لمدة شهر).", 89), 89 },
	titleKey   = { makeCipherTable("XV7 | التحقق", 101), 101 },
	phKey      = { makeCipherTable("أدخل المفتاح...", 109), 109 },
	confirm    = { makeCipherTable("تأكيد", 113), 113 },
	rights     = { makeCipherTable("حقوق XV7", 127), 127 },
	aimLockD   = { makeCipherTable("AIM LOCKED", 211), 211 },
}

local function T(keyName)
	local entry = STR[keyName]
	if not entry then return "" end
	return xcryptBytes(entry[1], entry[2])
end

local function normK(s)
	if type(s) ~= "string" then return "" end
	local out = {}
	for i = 1, #s do
		local ch = string.sub(s, i, i)
		if string.match(ch, "[A-Za-z0-9%-]") then
			table.insert(out, string.upper(ch))
		end
	end
	local res = table.concat(out)
	table.clear(out)
	return res
end

local ENC_KEYS = {}
local KEY_HASH_MAP = {}

local function fastTag(str)
	local h1 = 2166136261
	local h2 = 16777619
	for i = 1, #str do
		local b = string.byte(str, i)
		h1 = bxor32(h1, b)
		h1 = mul32(h1, 16777619)
		h2 = add32(mul32(h2, 1315423911), add32(b, i))
		h2 = bxor32(h2, rshift32(h2, 13))
	end
	return tostring(h1) .. ":" .. tostring(h2)
end

local function regKey(rawKey)
	local k = normK(rawKey)
	if k == "" then return end
	local tag = fastTag(k)
	if KEY_HASH_MAP[tag] then return end
	local slot = #ENC_KEYS + 1
	local seed = ((slot * 37) % 200) + 19
	ENC_KEYS[slot] = { makeCipherTable(k, seed), seed }
	KEY_HASH_MAP[tag] = slot
end

local function verifyKey(rawKey)
	local k = normK(rawKey)
	if k == "" then return false, "" end
	local tag = fastTag(k)
	local slot = KEY_HASH_MAP[tag]
	if not slot or not ENC_KEYS[slot] then return false, "" end
	local plain = xcryptBytes(ENC_KEYS[slot][1], ENC_KEYS[slot][2])
	local ok = (plain == k)
	return ok, ok and k or ""
end

regKey("XV7-TEST-KEY1-0001")
regKey("XV7-TEST-KEY2-0002")
regKey("XV7-VIP1-MOON-2026")
regKey("XV7-C4G89K2L7M3P")
regKey("XV7-H9N2P5R8T4V6")
regKey("XV7-K3M7Q9S2W5X8")

local ALPH = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
local genState = 305419896
for idx = 1, 1004 do
	local parts = {}
	genState = add32(genState, mul32(idx, 2654435761))
	for p = 1, 3 do
		genState = add32(mul32(genState, 1664525), 1013904223)
		local seg = {}
		for c = 1, 4 do
			local shifted = rshift32(genState, (c - 1) * 5)
			local v = ((shifted + p * 13 + idx) % #ALPH) + 1
			seg[c] = string.sub(ALPH, v, v)
		end
		parts[p] = table.concat(seg)
		table.clear(seg)
	end
	regKey("XV7-" .. table.concat(parts, "-"))
	table.clear(parts)
end

local function getLP()
	if Players.LocalPlayer then return Players.LocalPlayer end
	local t0 = os.clock()
	while not Players.LocalPlayer and (os.clock() - t0) < 15 do
		task.wait(0.05)
	end
	return Players.LocalPlayer
end

local LP = getLP()
if not LP then return end

local tBase = os.clock()
local function nowUnix()
	local ok1, v1 = pcall(function() return DateTime.now().UnixTimestamp end)
	if ok1 and type(v1) == "number" and v1 > 1700000000 then
		return math.floor(v1)
	end
	local ok2, v2 = pcall(function() return os.time() end)
	if ok2 and type(v2) == "number" and v2 > 1700000000 then
		return math.floor(v2)
	end
	return math.floor(1700000000 + (os.clock() - tBase))
end

local function getGuiParent()
	if type(gethui) == "function" then
		local okH, h = pcall(gethui)
		if okH and typeof(h) == "Instance" then
			return h
		end
	end
	local okC, cg = pcall(function() return CoreGui end)
	if okC and typeof(cg) == "Instance" then
		local okTest = pcall(function()
			local testF = Instance.new("Frame")
			testF.Parent = cg
			testF:Destroy()
		end)
		if okTest then return cg end
	end
	local okP, pg = pcall(function()
		return LP:FindFirstChildOfClass("PlayerGui") or LP:WaitForChild("PlayerGui", 8)
	end)
	if okP and typeof(pg) == "Instance" then
		return pg
	end
	return nil
end

local GP = getGuiParent()
if not GP then return end

local STORE_FILE = "XV7_Permanent_SingleAccount_Key.json"
local Store = { records = {} }
local activeKey = nil
local expired = false
local authenticated = false
local sessionGuard = nil
local conns, guis = {}, {}

local function trackC(c)
	if c then table.insert(conns, c) end
	return c
end

local function trackG(g)
	if g then table.insert(guis, g) end
	return g
end

local function hasFileIO()
	return type(isfile) == "function" and type(readfile) == "function" and type(writefile) == "function"
end

local function loadStore()
	if hasFileIO() then
		pcall(function()
			if isfile(STORE_FILE) then
				local raw = readfile(STORE_FILE)
				if type(raw) == "string" and #raw > 2 then
					local dec = HttpService:JSONDecode(raw)
					if type(dec) == "table" and type(dec.records) == "table" then
						Store = dec
					end
				end
			end
		end)
	end
	pcall(function()
		local holder = LP:FindFirstChild("XV7_Local_KeyCache")
		if holder and type(holder:GetAttribute("KeyData")) == "string" then
			local rawAttr = holder:GetAttribute("KeyData")
			if #rawAttr > 2 then
				local decAttr = HttpService:JSONDecode(rawAttr)
				if type(decAttr) == "table" and type(decAttr.records) == "table" then
					if type(Store.records) ~= "table" then Store.records = {} end
					for k, rec in pairs(decAttr.records) do
						if type(rec) == "table" and not Store.records[k] then
							Store.records[k] = rec
						end
					end
				end
			end
		end
	end)
end

local function saveStore()
	if type(Store) ~= "table" then return end
	if type(Store.records) ~= "table" then Store.records = {} end
	if hasFileIO() then
		pcall(function()
			writefile(STORE_FILE, HttpService:JSONEncode(Store))
		end)
	end
	pcall(function()
		local holder = LP:FindFirstChild("XV7_Local_KeyCache")
		if not holder then
			holder = Instance.new("Folder")
			holder.Name = "XV7_Local_KeyCache"
			holder.Parent = LP
		end
		holder:SetAttribute("KeyData", HttpService:JSONEncode(Store))
	end)
end

-- Permanent key claim: never expires, binds strictly to the single account (uid) that activates it
local function claimKey(raw, uid)
	local ok, k = verifyKey(raw)
	if not ok or k == "" then
		return false, T("badKey"), nil
	end
	local now = nowUnix()
	if type(Store.records) ~= "table" then
		Store.records = {}
	end
	local rec = Store.records[k]
	if type(rec) == "table" and rec.ownerUserId ~= nil then
		if tonumber(rec.ownerUserId) ~= tonumber(uid) then
			return false, "هذا المفتاح مرتبط بحساب واحد فقط ولا يعمل على حساب آخر.", nil
		end
		rec.permanent = true
		rec.lastSeenAt = now
		saveStore()
		return true, "تم التحقق بنجاح (مفتاح دائم لحسابك).", k
	end

	Store.records[k] = {
		ownerUserId = tonumber(uid),
		permanent = true,
		lockedSingleAccount = true,
		activatedAt = now,
		lastSeenAt = now
	}
	saveStore()
	return true, "تم تفعيل المفتاح للأبد على هذا الحساب فقط.", k
end

local function findSavedKeyForUser(uid)
	loadStore()
	if type(Store.records) ~= "table" then return nil end
	for k, rec in pairs(Store.records) do
		if type(rec) == "table" and tonumber(rec.ownerUserId) == tonumber(uid) then
			local okV, norm = verifyKey(k)
			if okV and norm ~= "" then
				return norm
			end
		end
	end
	return nil
end

local function destroyScriptAndPurge()
	if expired then return end
	expired = true
	authenticated = false
	sessionGuard = nil

	for _, c in ipairs(conns) do
		pcall(function() c:Disconnect() end)
	end
	table.clear(conns)

	for _, g in ipairs(guis) do
		pcall(function()
			if g and g.Parent then
				g.Enabled = false
				g:Destroy()
			end
		end)
	end
	table.clear(guis)

	for _, n in ipairs({"XV7_Unified_UI", "XV7_Key_UI", "XV7_ESP_Holder"}) do
		local ex = GP:FindFirstChild(n)
		if ex then pcall(function() ex:Destroy() end) end
	end

	pcall(function()
		local hum = LP.Character and LP.Character:FindFirstChildOfClass("Humanoid")
		if hum then hum.WalkSpeed = 16 end
		if workspace.CurrentCamera then workspace.CurrentCamera.FieldOfView = 70 end
	end)
end

local function makeDrag(frame)
	local dragging = false
	local activeInput = nil
	local dragStart = nil
	local frameStart = nil

	local function onPress(inp)
		if inp.UserInputType == Enum.UserInputType.MouseButton1 or inp.UserInputType == Enum.UserInputType.Touch then
			dragging = true
			activeInput = inp
			dragStart = inp.Position
			frameStart = frame.Position
		end
	end

	frame.Active = true
	trackC(frame.InputBegan:Connect(onPress))

	local function bindChildDrag(obj)
		if obj:IsA("TextButton") or obj:IsA("ImageButton") or obj:IsA("TextBox") then
			return
		end
		obj.Active = true
		trackC(obj.InputBegan:Connect(onPress))
	end

	for _, ch in ipairs(frame:GetDescendants()) do
		bindChildDrag(ch)
	end

	trackC(frame.DescendantAdded:Connect(bindChildDrag))

	trackC(UserInputService.InputChanged:Connect(function(inp)
		if not dragging or not dragStart or not frameStart then return end
		local validType = (inp.UserInputType == Enum.UserInputType.MouseMovement) or (inp.UserInputType == Enum.UserInputType.Touch and inp == activeInput)
		if validType then
			local delta = inp.Position - dragStart
			frame.Position = UDim2.new(
				frameStart.X.Scale,
				frameStart.X.Offset + delta.X,
				frameStart.Y.Scale,
				frameStart.Y.Offset + delta.Y
			)
		end
	end))

	trackC(UserInputService.InputEnded:Connect(function(inp)
		if inp == activeInput or inp.UserInputType == Enum.UserInputType.MouseButton1 or inp.UserInputType == Enum.UserInputType.Touch then
			dragging = false
			activeInput = nil
		end
	end))
end

loadStore()

local function startMain(expTs, claimedKey, guardToken)
	if expired or not claimedKey or not sessionGuard or guardToken ~= sessionGuard then return end
	authenticated = true
	activeKey = claimedKey

	local aimActive = false
	local aimTampered = false
	local S = {
		AimLock = false,
		AimStrength = "STRONG", -- "STRONG" or "WEAK"
		NoRecoil = false,
		WallCheck = true,
		ESP = false,
		MoveBoost = false,
		FovEnabled = false,
		RangePct = 69,
		FOV = 120,
		SpeedVal = 35
	}

	local bWS, bJP, bJH, bUJP, bFOV = nil, nil, nil, nil, nil
	local lastCamLook = nil
	local function cam() return workspace.CurrentCamera end

	local function getAimRadiusPx()
		return math.clamp(math.floor(15 + (S.RangePct / 100) * 185), 15, 200)
	end

	local function getAimLerpAlpha()
		local pct = math.clamp((S.RangePct or 0) / 100, 0, 1)
		if S.AimStrength == "WEAK" then
			return math.clamp(0.08 + pct * 0.14, 0.08, 0.22)
		end
		return math.clamp(0.55 + pct * 0.35, 0.55, 0.90)
	end

	local function isAimIntegrityValid(fovCircle)
		if expired or not authenticated or guardToken ~= sessionGuard then return false end
		if type(S.RangePct) ~= "number" or S.RangePct < 0 or S.RangePct > 100 then return false end
		if fovCircle and fovCircle.Parent == nil then return false end
		return true
	end

	local function capStats(h)
		if not h then return end
		if bWS == nil and type(h.WalkSpeed) == "number" and h.WalkSpeed > 0 then bWS = h.WalkSpeed end
		if bJP == nil and h.JumpPower ~= nil then bJP = h.JumpPower end
		if bJH == nil and h.JumpHeight ~= nil then bJH = h.JumpHeight end
		if bUJP == nil then bUJP = h.UseJumpPower end
	end

	local function syncSpeed(force)
		if expired or not authenticated then return end
		local h = LP.Character and LP.Character:FindFirstChildOfClass("Humanoid")
		if not h then return end
		capStats(h)
		local tgt = S.MoveBoost and S.SpeedVal or ((bWS and bWS > 0) and bWS or 16)
		if force or math.abs(h.WalkSpeed - tgt) > 0.05 then
			pcall(function() h.WalkSpeed = tgt end)
		end
	end

	local function syncJump(force)
		if expired or not authenticated then return end
		local ch = LP.Character
		local h = ch and ch:FindFirstChildOfClass("Humanoid")
		if not ch or not h then return end
		capStats(h)
		local ok, sz = pcall(function() return ch:GetExtentsSize() end)
		local hgt = (ok and sz and sz.Y > 1) and sz.Y or math.max(5, (h.HipHeight or 2) * 3)
		local jh = math.clamp(hgt * 3, 12, 75)
		local g = workspace.Gravity > 0 and workspace.Gravity or 196.2
		local jp = math.clamp(math.sqrt(2 * g * jh), 45, 175)
		pcall(function()
			if S.MoveBoost then
				if h.UseJumpPower then
					if force or math.abs((h.JumpPower or 0) - jp) > 1 then h.JumpPower = jp end
				else
					if h.JumpHeight ~= nil and (force or math.abs(h.JumpHeight - jh) > 0.5) then h.JumpHeight = jh end
				end
			else
				if bUJP ~= nil and h.UseJumpPower ~= bUJP then h.UseJumpPower = bUJP end
				if h.UseJumpPower then
					if bJP and math.abs((h.JumpPower or 0) - bJP) > 0.5 then h.JumpPower = bJP end
				else
					local restoreJH = (type(bJH) == "number" and bJH > 0) and bJH or 7.2
					if h.JumpHeight ~= nil and math.abs(h.JumpHeight - restoreJH) > 0.1 then
						h.JumpHeight = restoreJH
					end
				end
			end
		end)
	end

	local function syncFov(force)
		if expired or not authenticated then return end
		local c = cam()
		if not c then return end
		if bFOV == nil and type(c.FieldOfView) == "number" and c.FieldOfView > 0 and c.FieldOfView ~= 120 then
			bFOV = c.FieldOfView
		end
		local baseFov = (type(bFOV) == "number" and bFOV > 0) and bFOV or 70
		local tgt = S.FovEnabled and (S.FOV or 120) or baseFov
		if force or math.abs(c.FieldOfView - tgt) > 0.05 then
			pcall(function() c.FieldOfView = tgt end)
		end
	end

	local function applyNoRecoil(c)
		if not S.NoRecoil or not c then
			lastCamLook = nil
			return
		end
		local curLook = c.CFrame.LookVector
		if lastCamLook then
			local firing = UserInputService:IsMouseButtonPressed(Enum.UserInputType.MouseButton1)
			if firing then
				local dot = math.clamp(lastCamLook:Dot(curLook), -1, 1)
				local angleDeg = math.deg(math.acos(dot))
				if angleDeg > 0.12 and angleDeg < 15 then
					local blend = aimActive and 0.35 or 0.65
					local stabilizedLook = curLook:Lerp(lastCamLook, blend).Unit
					c.CFrame = CFrame.lookAt(c.CFrame.Position, c.CFrame.Position + stabilizedLook)
					curLook = c.CFrame.LookVector
				end
			end
		end
		lastCamLook = curLook
	end

	trackC(LP.CharacterAdded:Connect(function(ch)
		if expired or not authenticated then return end
		bWS, bJP, bJH, bUJP, bFOV = nil, nil, nil, nil, nil
		lastCamLook = nil
		local h = ch:FindFirstChildOfClass("Humanoid") or ch:WaitForChild("Humanoid", 5)
		if h then
			task.wait(0.2)
			if expired or not authenticated then return end
			capStats(h); syncSpeed(true); syncJump(true); syncFov()
		end
	end))

	for _, n in ipairs({"XV7_Unified_UI", "XV7_ESP_Holder"}) do
		local oldG = GP:FindFirstChild(n)
		if oldG then pcall(function() oldG:Destroy() end) end
	end

	local SG = Instance.new("ScreenGui")
	SG.Name = "XV7_Unified_UI"; SG.ResetOnSpawn = false; SG.DisplayOrder = 999
	SG.ZIndexBehavior = Enum.ZIndexBehavior.Sibling; SG.Parent = GP
	trackG(SG)

	local EspHolder = Instance.new("ScreenGui")
	EspHolder.Name = "XV7_ESP_Holder"; EspHolder.ResetOnSpawn = false; EspHolder.DisplayOrder = 998
	EspHolder.ZIndexBehavior = Enum.ZIndexBehavior.Sibling; EspHolder.Parent = GP
	trackG(EspHolder)

	local radInit = getAimRadiusPx()
	local FOVC = Instance.new("Frame")
	FOVC.Name = "FOVCircle"; FOVC.AnchorPoint = Vector2.new(0.5, 0.5); FOVC.Position = UDim2.new(0.5, 0, 0.5, 0)
	FOVC.Size = UDim2.new(0, radInit * 2, 0, radInit * 2); FOVC.BackgroundTransparency = 1; FOVC.Visible = false; FOVC.ZIndex = 2; FOVC.Parent = SG
	Instance.new("UICorner", FOVC).CornerRadius = UDim.new(1, 0)
	local FOVS = Instance.new("UIStroke"); FOVS.Color = Color3.fromRGB(142, 92, 232); FOVS.Thickness = 1.5; FOVS.Transparency = 0.25; FOVS.Parent = FOVC

	local espBBs, espHls = {}, {}
	local function hpCol(r)
		r = math.clamp(r, 0, 1)
		if r > 0.5 then return Color3.fromRGB(250, 204, 21):Lerp(Color3.fromRGB(74, 222, 128), (r - 0.5) * 2) end
		return Color3.fromRGB(248, 113, 113):Lerp(Color3.fromRGB(250, 204, 21), r * 2)
	end

	local function buildBillboard(key, nameText)
		local ok, res = pcall(function()
			local bb = Instance.new("BillboardGui")
			bb.Name = "XV7_BB_" .. key
			bb.Size = UDim2.new(0, 150, 0, 28)
			bb.StudsOffsetWorldSpace = Vector3.new(0, 2.3, 0)
			bb.AlwaysOnTop = true
			bb.MaxDistance = 550
			bb.Parent = EspHolder

			local lbl = Instance.new("TextLabel")
			lbl.Size = UDim2.new(1, 0, 0, 16)
			lbl.BackgroundTransparency = 1
			lbl.Font = Enum.Font.GothamBold
			lbl.TextSize = 12
			lbl.TextStrokeTransparency = 0.2
			lbl.TextColor3 = Color3.fromRGB(226, 229, 234)
			lbl.Text = nameText
			lbl.Parent = bb

			local bg = Instance.new("Frame")
			bg.Size = UDim2.new(0, 72, 0, 5)
			bg.Position = UDim2.new(0.5, -36, 0, 18)
			bg.BackgroundColor3 = Color3.fromRGB(26, 29, 34)
			bg.BackgroundTransparency = 0.2
			bg.BorderSizePixel = 0
			bg.Parent = bb
			Instance.new("UICorner", bg).CornerRadius = UDim.new(1, 0)

			local fl = Instance.new("Frame")
			fl.Size = UDim2.new(1, 0, 1, 0)
			fl.BackgroundColor3 = Color3.fromRGB(74, 222, 128)
			fl.BorderSizePixel = 0
			fl.Parent = bg
			Instance.new("UICorner", fl).CornerRadius = UDim.new(1, 0)

			return {Gui = bb, Label = lbl, HPBg = bg, HPFill = fl}
		end)
		return ok and res or nil
	end

	local function updESP()
		if expired or not authenticated then return end
		local myR = LP.Character and (LP.Character:FindFirstChild("HumanoidRootPart") or LP.Character:FindFirstChild("Head"))
		local act = {}

		for _, pl in ipairs(Players:GetPlayers()) do
			if pl ~= LP and pl.Character then
				local k = "P_" .. tostring(pl.UserId)
				act[k] = true
				local hum = pl.Character:FindFirstChildOfClass("Humanoid")
				local head = pl.Character:FindFirstChild("Head")
				local root = pl.Character:FindFirstChild("HumanoidRootPart") or head or pl.Character:FindFirstChildWhichIsA("BasePart")
				local adornee = (head and head:IsA("BasePart")) and head or root

				local item = espBBs[k]
				if not item or not item.Gui or not item.Gui.Parent then
					item = buildBillboard(k, pl.DisplayName)
					if item then espBBs[k] = item end
				end

				local hl = espHls[k]
				if not hl then
					local okH, iH = pcall(function() return Instance.new("Highlight") end)
					if okH and iH then
						hl = iH
						pcall(function() hl.DepthMode = Enum.HighlightDepthMode.AlwaysOnTop end)
						hl.FillColor = Color3.fromRGB(122, 74, 212)
						hl.OutlineColor = Color3.fromRGB(218, 221, 226)
						hl.FillTransparency = 0.65
						hl.OutlineTransparency = 0.1
						espHls[k] = hl
					end
				end

				if item then
					if S.ESP and hum and hum.Health > 0 and adornee and root then
						local dist = myR and math.floor((myR.Position - root.Position).Magnitude) or 0
						item.Gui.Adornee = adornee
						item.Gui.Enabled = true
						item.Label.Text = string.format("%s [%d]", pl.DisplayName, dist)
						local mhp = (hum.MaxHealth and hum.MaxHealth > 0) and hum.MaxHealth or 100
						local r = math.clamp(hum.Health / mhp, 0, 1)
						item.HPFill.Size = UDim2.new(r, 0, 1, 0)
						item.HPFill.BackgroundColor3 = hpCol(r)
					else
						item.Gui.Enabled = false
					end
				end

				if hl then
					if S.ESP and hum and hum.Health > 0 and root then
						pcall(function() hl.Adornee = pl.Character; hl.Parent = EspHolder; hl.Enabled = true end)
					else
						pcall(function() hl.Enabled = false end)
					end
				end
			end
		end

		for k, v in pairs(espBBs) do
			if not act[k] then
				pcall(function() if v.Gui then v.Gui:Destroy() end end)
				espBBs[k] = nil
			end
		end
		for k, v in pairs(espHls) do
			if not act[k] then
				pcall(function() v:Destroy() end)
				espHls[k] = nil
			end
		end
	end

	local MF = Instance.new("Frame")
	MF.Name = "XV7_MainFrame"
	MF.Size = UDim2.new(0, 228, 0, 372)
	MF.Position = UDim2.new(0.5, -114, 0.5, -186)
	MF.BackgroundColor3 = Color3.fromRGB(12, 14, 17)
	MF.BorderSizePixel = 0
	MF.Active = true
	MF.ZIndex = 10
	MF.Parent = SG
	Instance.new("UICorner", MF).CornerRadius = UDim.new(0, 11)

	local MS = Instance.new("UIStroke")
	MS.Color = Color3.fromRGB(61, 66, 74)
	MS.Thickness = 1.3
	MS.Parent = MF

	local TitleLbl = Instance.new("TextLabel")
	TitleLbl.Size = UDim2.new(1, -24, 0, 20)
	TitleLbl.Position = UDim2.new(0, 12, 0, 8)
	TitleLbl.BackgroundTransparency = 1
	TitleLbl.Text = "XV7"
	TitleLbl.TextColor3 = Color3.fromRGB(232, 234, 238)
	TitleLbl.Font = Enum.Font.GothamBlack
	TitleLbl.TextSize = 18
	TitleLbl.TextXAlignment = Enum.TextXAlignment.Left
	TitleLbl.ZIndex = 12
	TitleLbl.Parent = MF

	local SubLbl = Instance.new("TextLabel")
	SubLbl.Size = UDim2.new(1, -24, 0, 14)
	SubLbl.Position = UDim2.new(0, 12, 0, 27)
	SubLbl.BackgroundTransparency = 1
	SubLbl.Text = T("rights")
	SubLbl.TextColor3 = Color3.fromRGB(156, 161, 169)
	SubLbl.Font = Enum.Font.GothamMedium
	SubLbl.TextSize = 11
	SubLbl.TextXAlignment = Enum.TextXAlignment.Left
	SubLbl.ZIndex = 12
	SubLbl.Parent = MF

	local function makeRowButton(yPos, height, labelText)
		local b = Instance.new("TextButton")
		b.Size = UDim2.new(1, -20, 0, height)
		b.Position = UDim2.new(0, 10, 0, yPos)
		b.BackgroundColor3 = Color3.fromRGB(29, 33, 38)
		b.Text = labelText
		b.TextColor3 = Color3.fromRGB(228, 230, 235)
		b.Font = Enum.Font.GothamBold
		b.TextSize = 11
		b.AutoButtonColor = false
		b.BorderSizePixel = 0
		b.ZIndex = 13
		b.Parent = MF
		Instance.new("UICorner", b).CornerRadius = UDim.new(0, 6)
		local st = Instance.new("UIStroke")
		st.Color = Color3.fromRGB(58, 63, 71)
		st.Thickness = 1
		st.Parent = b
		return b, st
	end

	local BtnAim, StrokeAim = makeRowButton(45, 28, "AIM LOCK")
	local BtnPower, StrokePower = makeRowButton(78, 28, "AIM POWER: STRONG")
	local BtnRecoil, StrokeRecoil = makeRowButton(111, 28, "NO RECOIL")
	local BtnEsp, StrokeEsp = makeRowButton(144, 28, "ESP")
	local BtnMove, StrokeMove = makeRowButton(177, 28, "SPEED + JUMP")
	local BtnFov, StrokeFov = makeRowButton(210, 28, "FOV: 120")

	local BtnHide, StrokeHide = makeRowButton(243, 29, "HIDE MENU")
	BtnHide.BackgroundColor3 = Color3.fromRGB(32, 36, 42)

	local HideKeyLbl = Instance.new("TextLabel")
	HideKeyLbl.Size = UDim2.new(0, 75, 0, 22)
	HideKeyLbl.Position = UDim2.new(0, 12, 0, 277)
	HideKeyLbl.BackgroundTransparency = 1
	HideKeyLbl.Text = "Hide key:"
	HideKeyLbl.TextColor3 = Color3.fromRGB(214, 217, 223)
	HideKeyLbl.Font = Enum.Font.GothamMedium
	HideKeyLbl.TextSize = 11
	HideKeyLbl.TextXAlignment = Enum.TextXAlignment.Left
	HideKeyLbl.ZIndex = 12
	HideKeyLbl.Parent = MF

	local HideKeyPill = Instance.new("TextButton")
	HideKeyPill.Size = UDim2.new(0, 82, 0, 22)
	HideKeyPill.Position = UDim2.new(1, -92, 0, 277)
	HideKeyPill.BackgroundColor3 = Color3.fromRGB(29, 33, 38)
	HideKeyPill.Text = "Right Shift"
	HideKeyPill.TextColor3 = Color3.fromRGB(228, 230, 235)
	HideKeyPill.Font = Enum.Font.GothamMedium
	HideKeyPill.TextSize = 11
	HideKeyPill.BorderSizePixel = 0
	HideKeyPill.ZIndex = 13
	HideKeyPill.Parent = MF
	Instance.new("UICorner", HideKeyPill).CornerRadius = UDim.new(0, 6)
	local hkStroke = Instance.new("UIStroke")
	hkStroke.Color = Color3.fromRGB(58, 63, 71)
	hkStroke.Thickness = 1
	hkStroke.Parent = HideKeyPill

	local StatusLine1 = Instance.new("TextLabel")
	StatusLine1.Size = UDim2.new(1, -56, 0, 14)
	StatusLine1.Position = UDim2.new(0, 12, 0, 303)
	StatusLine1.BackgroundTransparency = 1
	StatusLine1.Text = "Rec: OFF | Aim: OFF"
	StatusLine1.TextColor3 = Color3.fromRGB(210, 213, 219)
	StatusLine1.Font = Enum.Font.GothamMedium
	StatusLine1.TextSize = 11
	StatusLine1.TextXAlignment = Enum.TextXAlignment.Left
	StatusLine1.ZIndex = 12
	StatusLine1.Parent = MF

	local StatusLine2 = Instance.new("TextLabel")
	StatusLine2.Size = UDim2.new(1, -56, 0, 14)
	StatusLine2.Position = UDim2.new(0, 12, 0, 317)
	StatusLine2.BackgroundTransparency = 1
	StatusLine2.Text = "ESP: OFF | Wall: ON"
	StatusLine2.TextColor3 = Color3.fromRGB(210, 213, 219)
	StatusLine2.Font = Enum.Font.GothamMedium
	StatusLine2.TextSize = 11
	StatusLine2.TextXAlignment = Enum.TextXAlignment.Left
	StatusLine2.ZIndex = 12
	StatusLine2.Parent = MF

	local SliderLbl = Instance.new("TextLabel")
	SliderLbl.Size = UDim2.new(1, -56, 0, 14)
	SliderLbl.Position = UDim2.new(0, 12, 0, 331)
	SliderLbl.BackgroundTransparency = 1
	SliderLbl.Text = "Aim FOV: " .. tostring(S.RangePct) .. "% | FOV: " .. tostring(S.FOV)
	SliderLbl.TextColor3 = Color3.fromRGB(210, 213, 219)
	SliderLbl.Font = Enum.Font.GothamMedium
	SliderLbl.TextSize = 11
	SliderLbl.TextXAlignment = Enum.TextXAlignment.Left
	SliderLbl.ZIndex = 12
	SliderLbl.Parent = MF

	local SliderTrack = Instance.new("TextButton")
	SliderTrack.Size = UDim2.new(1, -60, 0, 9)
	SliderTrack.Position = UDim2.new(0, 12, 0, 352)
	SliderTrack.BackgroundColor3 = Color3.fromRGB(36, 40, 47)
	SliderTrack.Text = ""
	SliderTrack.AutoButtonColor = false
	SliderTrack.BorderSizePixel = 0
	SliderTrack.ZIndex = 13
	SliderTrack.Parent = MF
	Instance.new("UICorner", SliderTrack).CornerRadius = UDim.new(1, 0)

	local SliderFill = Instance.new("Frame")
	SliderFill.Size = UDim2.new(S.RangePct / 100, 0, 1, 0)
	SliderFill.BackgroundColor3 = Color3.fromRGB(122, 74, 212)
	SliderFill.BorderSizePixel = 0
	SliderFill.ZIndex = 14
	SliderFill.Parent = SliderTrack
	Instance.new("UICorner", SliderFill).CornerRadius = UDim.new(1, 0)

	local SliderThumb = Instance.new("Frame")
	SliderThumb.Size = UDim2.new(0, 13, 0, 13)
	SliderThumb.AnchorPoint = Vector2.new(0.5, 0.5)
	SliderThumb.Position = UDim2.new(S.RangePct / 100, 0, 0.5, 0)
	SliderThumb.BackgroundColor3 = Color3.fromRGB(230, 232, 236)
	SliderThumb.BorderSizePixel = 0
	SliderThumb.ZIndex = 15
	SliderThumb.Parent = SliderTrack
	Instance.new("UICorner", SliderThumb).CornerRadius = UDim.new(0, 4)

	local ReopenCircle = Instance.new("TextButton")
	ReopenCircle.Name = "XV7_ReopenCircle"
	ReopenCircle.Size = UDim2.new(0, 34, 0, 34)
	ReopenCircle.Position = UDim2.new(1, -40, 1, -40)
	ReopenCircle.BackgroundColor3 = Color3.fromRGB(230, 232, 236)
	ReopenCircle.Text = "XV7"
	ReopenCircle.TextColor3 = Color3.fromRGB(22, 25, 30)
	ReopenCircle.Font = Enum.Font.GothamBold
	ReopenCircle.TextSize = 9
	ReopenCircle.BorderSizePixel = 0
	ReopenCircle.ZIndex = 20
	ReopenCircle.Parent = MF
	Instance.new("UICorner", ReopenCircle).CornerRadius = UDim.new(1, 0)

	local FloatingCircle = Instance.new("TextButton")
	FloatingCircle.Name = "XV7_Floating_Circle"
	FloatingCircle.Size = UDim2.new(0, 40, 0, 40)
	FloatingCircle.Position = UDim2.new(0.05, 0, 0.25, 0)
	FloatingCircle.BackgroundColor3 = Color3.fromRGB(22, 25, 30)
	FloatingCircle.Text = "XV7"
	FloatingCircle.TextColor3 = Color3.fromRGB(230, 232, 236)
	FloatingCircle.Font = Enum.Font.GothamBold
	FloatingCircle.TextSize = 10
	FloatingCircle.Visible = false
	FloatingCircle.Active = true
	FloatingCircle.BorderSizePixel = 0
	FloatingCircle.ZIndex = 25
	FloatingCircle.Parent = SG
	Instance.new("UICorner", FloatingCircle).CornerRadius = UDim.new(1, 0)
	makeDrag(FloatingCircle)
	local fcStroke = Instance.new("UIStroke")
	fcStroke.Color = Color3.fromRGB(122, 74, 212)
	fcStroke.Thickness = 1.5
	fcStroke.Parent = FloatingCircle

	makeDrag(MF)

	local function refreshVisuals()
		local r = getAimRadiusPx()
		FOVC.Size = UDim2.new(0, r * 2, 0, r * 2)
		FOVC.Visible = (aimActive and not aimTampered)

		if aimTampered then
			BtnAim.Text = T("aimLockD")
			BtnAim.BackgroundColor3 = Color3.fromRGB(68, 22, 28)
			StrokeAim.Color = Color3.fromRGB(248, 113, 113)
		else
			BtnAim.Text = aimActive and "AIM LOCK [ON]" or "AIM LOCK"
			BtnAim.BackgroundColor3 = aimActive and Color3.fromRGB(54, 34, 82) or Color3.fromRGB(29, 33, 38)
			StrokeAim.Color = aimActive and Color3.fromRGB(122, 74, 212) or Color3.fromRGB(58, 63, 71)
		end

		local isStrong = (S.AimStrength ~= "WEAK")
		BtnPower.Text = isStrong and "AIM POWER: STRONG (قوي)" or "AIM POWER: WEAK (ضعيف)"
		BtnPower.BackgroundColor3 = isStrong and Color3.fromRGB(54, 34, 82) or Color3.fromRGB(36, 40, 48)
		StrokePower.Color = isStrong and Color3.fromRGB(122, 74, 212) or Color3.fromRGB(95, 102, 115)

		BtnRecoil.Text = S.NoRecoil and "NO RECOIL [ON]" or "NO RECOIL"
		BtnRecoil.BackgroundColor3 = S.NoRecoil and Color3.fromRGB(54, 34, 82) or Color3.fromRGB(29, 33, 38)
		StrokeRecoil.Color = S.NoRecoil and Color3.fromRGB(122, 74, 212) or Color3.fromRGB(58, 63, 71)

		BtnEsp.Text = S.ESP and "ESP [ON]" or "ESP"
		BtnEsp.BackgroundColor3 = S.ESP and Color3.fromRGB(54, 34, 82) or Color3.fromRGB(29, 33, 38)
		StrokeEsp.Color = S.ESP and Color3.fromRGB(122, 74, 212) or Color3.fromRGB(58, 63, 71)

		BtnMove.Text = S.MoveBoost and "SPEED + JUMP [ON]" or "SPEED + JUMP"
		BtnMove.BackgroundColor3 = S.MoveBoost and Color3.fromRGB(54, 34, 82) or Color3.fromRGB(29, 33, 38)
		StrokeMove.Color = S.MoveBoost and Color3.fromRGB(122, 74, 212) or Color3.fromRGB(58, 63, 71)

		BtnFov.Text = S.FovEnabled and ("FOV: " .. tostring(S.FOV) .. " [ON]") or ("FOV: " .. tostring(S.FOV))
		BtnFov.BackgroundColor3 = S.FovEnabled and Color3.fromRGB(54, 34, 82) or Color3.fromRGB(29, 33, 38)
		StrokeFov.Color = S.FovEnabled and Color3.fromRGB(122, 74, 212) or Color3.fromRGB(58, 63, 71)

		local pTag = isStrong and "STRONG" or "WEAK"
		StatusLine1.Text = string.format("Rec: %s | Aim: %s (%s)", S.NoRecoil and "ON" or "OFF", aimActive and "ON" or "OFF", pTag)
		StatusLine2.Text = string.format("ESP: %s | Wall: %s", S.ESP and "ON" or "OFF", S.WallCheck and "ON" or "OFF")
		SliderLbl.Text = "Aim FOV: " .. tostring(S.RangePct) .. "% | FOV: " .. tostring(S.FovEnabled and S.FOV or (bFOV or 70))

		local pctNorm = math.clamp(S.RangePct / 100, 0, 1)
		SliderFill.Size = UDim2.new(pctNorm, 0, 1, 0)
		SliderThumb.Position = UDim2.new(pctNorm, 0, 0.5, 0)
	end

	local function lockAimForSession()
		aimTampered = true
		aimActive = false
		S.AimLock = false
		FOVC.Visible = false
		refreshVisuals()
	end

	local function setAimState(enabled)
		if aimTampered or not isAimIntegrityValid(FOVC) then
			lockAimForSession()
			return
		end
		aimActive = (enabled == true)
		S.AimLock = aimActive
		refreshVisuals()
	end

	local function setSliderPct(val)
		local n = math.clamp(math.floor(tonumber(val) or S.RangePct), 0, 100)
		S.RangePct = n
		refreshVisuals()
	end

	local draggingSlider = false
	trackC(SliderTrack.InputBegan:Connect(function(inp)
		if inp.UserInputType == Enum.UserInputType.MouseButton1 or inp.UserInputType == Enum.UserInputType.Touch then
			draggingSlider = true
			local rel = math.clamp((inp.Position.X - SliderTrack.AbsolutePosition.X) / math.max(1, SliderTrack.AbsoluteSize.X), 0, 1)
			setSliderPct(rel * 100)
		end
	end))
	trackC(UserInputService.InputEnded:Connect(function(inp)
		if inp.UserInputType == Enum.UserInputType.MouseButton1 or inp.UserInputType.Touch then
			draggingSlider = false
		end
	end))
	trackC(UserInputService.InputChanged:Connect(function(inp)
		if draggingSlider and (inp.UserInputType == Enum.UserInputType.MouseMovement or inp.UserInputType.Touch) then
			local rel = math.clamp((inp.Position.X - SliderTrack.AbsolutePosition.X) / math.max(1, SliderTrack.AbsoluteSize.X), 0, 1)
			setSliderPct(rel * 100)
		end
	end))

	trackC(BtnAim.MouseButton1Click:Connect(function()
		if aimTampered then
			lockAimForSession()
			return
		end
		setAimState(not aimActive)
	end))

	trackC(BtnPower.MouseButton1Click:Connect(function()
		if S.AimStrength == "WEAK" then
			S.AimStrength = "STRONG"
		else
			S.AimStrength = "WEAK"
		end
		refreshVisuals()
	end))

	trackC(BtnRecoil.MouseButton1Click:Connect(function()
		S.NoRecoil = not S.NoRecoil
		lastCamLook = nil
		refreshVisuals()
	end))

	trackC(BtnEsp.MouseButton1Click:Connect(function()
		S.ESP = not S.ESP
		refreshVisuals()
	end))

	trackC(BtnMove.MouseButton1Click:Connect(function()
		S.MoveBoost = not S.MoveBoost
		syncSpeed(true)
		syncJump(true)
		refreshVisuals()
	end))

	trackC(BtnFov.MouseButton1Click:Connect(function()
		S.FOV = 120
		S.FovEnabled = not S.FovEnabled
		syncFov(true)
		refreshVisuals()
	end))

	local function toggleMenuVisibility()
		local nextVis = not MF.Visible
		MF.Visible = nextVis
		FloatingCircle.Visible = not nextVis
	end

	trackC(BtnHide.MouseButton1Click:Connect(toggleMenuVisibility))
	trackC(ReopenCircle.MouseButton1Click:Connect(toggleMenuVisibility))
	trackC(FloatingCircle.MouseButton1Click:Connect(toggleMenuVisibility))
	trackC(HideKeyPill.MouseButton1Click:Connect(toggleMenuVisibility))

	trackC(UserInputService.InputBegan:Connect(function(inp, gpe)
		if not gpe and (inp.KeyCode == Enum.KeyCode.RightShift or inp.KeyCode == Enum.KeyCode.Insert) then
			toggleMenuVisibility()
		end
	end))

	local function isTargetVisible(cameraObj, targetPart, targetChar)
		if not S.WallCheck then return true end
		local origin = cameraObj.CFrame.Position
		local dir = targetPart.Position - origin
		local dist = dir.Magnitude
		if dist <= 0.01 then return true end
		local params = RaycastParams.new()
		params.FilterType = Enum.RaycastFilterType.Exclude
		local ignoreList = {}
		if LP.Character then table.insert(ignoreList, LP.Character) end
		if targetChar then table.insert(ignoreList, targetChar) end
		params.FilterDescendantsInstances = ignoreList
		params.IgnoreWater = true
		local res = workspace:Raycast(origin, dir, params)
		if not res then return true end
		return res.Instance and res.Instance:IsDescendantOf(targetChar)
	end

	local function closestHead()
		local c = cam()
		if not c then return nil end
		local best, bestD = nil, getAimRadiusPx()
		local ctr = Vector2.new(c.ViewportSize.X / 2, c.ViewportSize.Y / 2)
		for _, pl in ipairs(Players:GetPlayers()) do
			if pl ~= LP and pl.Character then
				local hd = pl.Character:FindFirstChild("Head")
				local hm = pl.Character:FindFirstChildOfClass("Humanoid")
				if hd and hm and hm.Health > 0 then
					local sp, on = c:WorldToViewportPoint(hd.Position)
					if on and sp.Z > 0 then
						local d = (Vector2.new(sp.X, sp.Y) - ctr).Magnitude
						if d <= bestD and isTargetVisible(c, hd, pl.Character) then
							bestD = d
							best = hd
						end
					end
				end
			end
		end
		return best
	end

	refreshVisuals()

	trackC(RunService.Heartbeat:Connect(function()
		if expired or not authenticated or guardToken ~= sessionGuard then return end
	end))

	trackC(RunService.RenderStepped:Connect(function()
		if expired or not authenticated or guardToken ~= sessionGuard then return end

		local c = cam()
		syncFov(); syncSpeed(false); syncJump(false); updESP()

		if aimTampered or not isAimIntegrityValid(FOVC) then
			lockAimForSession()
			return
		end

		if S.AimLock ~= aimActive then
			lockAimForSession()
			return
		end

		if aimActive and c then
			local tg = closestHead()
			if tg then
				local alpha = getAimLerpAlpha()
				c.CFrame = c.CFrame:Lerp(CFrame.new(c.CFrame.Position, tg.Position), alpha)
			end
		end

		applyNoRecoil(c)
	end))
end

local function launchWithKey(keyStr)
	if expired then return end
	local okV, normK = verifyKey(keyStr)
	if not okV or normK == "" then return false end
	local rec = (type(Store.records) == "table") and Store.records[normK] or nil
	if type(rec) == "table" and rec.ownerUserId ~= nil and tonumber(rec.ownerUserId) ~= tonumber(LP.UserId) then
		return false
	end
	sessionGuard = tostring(nowUnix()) .. "_" .. tostring(LP.UserId) .. "_" .. tostring(#ENC_KEYS)
	startMain(0, normK, sessionGuard)
	return true
end

for _, n in ipairs({"XV7_Key_UI", "XV7_Unified_UI", "XV7_ESP_Holder"}) do
	local oldG = GP:FindFirstChild(n)
	if oldG then pcall(function() oldG:Destroy() end) end
end

local savedKey = findSavedKeyForUser(LP.UserId)
if savedKey and launchWithKey(savedKey) then
	return
end

local KG = Instance.new("ScreenGui"); KG.Name = "XV7_Key_UI"; KG.ResetOnSpawn = false; KG.DisplayOrder = 1000
KG.ZIndexBehavior = Enum.ZIndexBehavior.Sibling; KG.Parent = GP; trackG(KG)

local KC = Instance.new("Frame"); KC.Size = UDim2.new(0, 326, 0, 192); KC.Position = UDim2.new(0.5, -163, 0.5, -96)
KC.BackgroundColor3 = Color3.fromRGB(12, 14, 17); KC.BorderSizePixel = 0; KC.Active = true; KC.ZIndex = 10; KC.Parent = KG
Instance.new("UICorner", KC).CornerRadius = UDim.new(0, 14); makeDrag(KC)
local KS = Instance.new("UIStroke"); KS.Color = Color3.fromRGB(61, 66, 74); KS.Thickness = 1.4; KS.Parent = KC

local KH = Instance.new("TextLabel"); KH.Size = UDim2.new(1, -32, 0, 28); KH.Position = UDim2.new(0, 18, 0, 12); KH.BackgroundTransparency = 1
KH.Text = "XV7"; KH.TextColor3 = Color3.fromRGB(232, 234, 238); KH.Font = Enum.Font.GothamBlack; KH.TextSize = 20
KH.TextXAlignment = Enum.TextXAlignment.Left; KH.ZIndex = 12; KH.Parent = KC

local KS2 = Instance.new("TextLabel"); KS2.Size = UDim2.new(1, -32, 0, 18); KS2.Position = UDim2.new(0, 19, 0, 38); KS2.BackgroundTransparency = 1
KS2.Text = T("rights"); KS2.TextColor3 = Color3.fromRGB(156, 161, 169); KS2.Font = Enum.Font.GothamMedium; KS2.TextSize = 12
KS2.TextXAlignment = Enum.TextXAlignment.Left; KS2.ZIndex = 12; KS2.Parent = KC

local KI = Instance.new("TextBox"); KI.Size = UDim2.new(1, -32, 0, 38); KI.Position = UDim2.new(0, 16, 0, 64); KI.BackgroundColor3 = Color3.fromRGB(29, 33, 38)
KI.PlaceholderText = T("phKey"); KI.PlaceholderColor3 = Color3.fromRGB(138, 143, 152); KI.Text = ""; KI.TextColor3 = Color3.fromRGB(228, 230, 235)
KI.Font = Enum.Font.GothamBold; KI.TextSize = 13; KI.ClearTextOnFocus = false; KI.BorderSizePixel = 0; KI.ZIndex = 14; KI.Parent = KC
Instance.new("UICorner", KI).CornerRadius = UDim.new(0, 8)

local SB = Instance.new("TextButton"); SB.Size = UDim2.new(1, -32, 0, 38); SB.Position = UDim2.new(0, 16, 0, 110); SB.BackgroundColor3 = Color3.fromRGB(42, 47, 55)
SB.Text = T("confirm"); SB.TextColor3 = Color3.fromRGB(232, 234, 238); SB.Font = Enum.Font.GothamBold; SB.TextSize = 13; SB.BorderSizePixel = 0; SB.ZIndex = 15; SB.Parent = KC
Instance.new("UICorner", SB).CornerRadius = UDim.new(0, 8)

local SL = Instance.new("TextLabel"); SL.Size = UDim2.new(1, -32, 0, 26); SL.Position = UDim2.new(0, 16, 0, 154); SL.BackgroundTransparency = 1
SL.TextWrapped = true; SL.Text = ""; SL.TextColor3 = Color3.fromRGB(185, 190, 200); SL.Font = Enum.Font.GothamMedium; SL.TextSize = 11; SL.ZIndex = 13; SL.Parent = KC

local function submitK()
	if expired then return end
	local ok, msg, ck = claimKey(KI.Text, LP.UserId)
	if ok and ck then
		SL.Text = msg; SL.TextColor3 = Color3.fromRGB(74, 222, 128); task.wait(0.15)
		if KG and KG.Parent then KG:Destroy() end
		launchWithKey(ck)
	else
		SL.Text = msg; SL.TextColor3 = Color3.fromRGB(248, 113, 113)
	end
end

trackC(SB.MouseButton1Click:Connect(submitK))
trackC(KI.FocusLost:Connect(function(ep) if ep then submitK() end end))
