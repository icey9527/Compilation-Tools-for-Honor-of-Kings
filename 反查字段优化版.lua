function BaVal(add, type)
    return gg.getValues({[1] = {address = add, flags = type}})[1]['value']
end

function BaAdd(add)
    return gg.getValues({[1] = {address = add, flags = 32}})[1]['value'] & 0xFFFFFFFFFF
end

function IfField(add)
return add > metadata.start and add < metadata["end"] and add
end
function FilterAdd(Tab)
local Tab,Tab_,Tab_n = gg.getValues(Tab),{},{}
for i, v in pairs(Tab) do
if v.value > 0x1000000000 and v.value < 0xFFFFFFFFFF then
table.insert(Tab_, {address = v.value + 16, flags = 32})
table.insert(Tab_n, i)
end
end
if #Tab_ < 1 then return end
local Tab_ = gg.getValues(Tab_)
for i, v in pairs(Tab_) do
if IfField(v.value) then return Tab[Tab_n[i]].address end
end
end

function readUtf8String(addr)
    local str = {}
    local t = {}
    local i = 1
    local maxBytes = 128
    for i = 1, maxBytes do
        t[i] = {["address"] = addr + (i - 1), ["flags"] = gg.TYPE_BYTE}
    end
    local values = gg.getValues(t)
    for i, v in ipairs(values) do
        if v["value"] == 0 then
            break
        end
        str[i] = string.char(v["value"])
    end
    return table.concat(str)
end

function compareTables(t1, t2)
    return t1.offset < t2.offset
end

function GetFields(add)
    local Tab = {}
    for i = 0, 100 do
        local Fields = BaAdd(add + i * 32)
        local offset = BaVal(add + 24 + i * 32, 4)
        if not IfField(Fields) then break end
        table.insert(Tab, {Fields = readUtf8String(Fields), offset = offset})
    end
    return Tab
end

metadata = gg.getRangesList("global-metadata")[1]
time = os.clock()

local range = gg.prompt({'反查范围(函数头0即可)[20;200]'}, {'0'}, {'number'})
if not range then return end
local Results = gg.getResults(gg.getResultsCount())
for k, v in pairs(Results) do
print('[' .. k .. '] ——————')
    local store_Tab,add = {}, nil
    for i = 0, range[1] do
       table.insert(store_Tab, {address = v.address - i * 4, flags = 32})
    end
    
local add = FilterAdd(store_Tab)

    if add then
        local addr = BaVal(add, 32)
        local adds = BaAdd(BaAdd(addr + 152))
        local class = readUtf8String(BaAdd(addr + 16))
        local method = readUtf8String(BaAdd(adds + 24))
        local GetFields_Start = BaAdd(addr + 128) + 32
        local Function = BaAdd(adds)
        local Fields = GetFields(GetFields_Start)

        local alert = '类名：' .. class .. '\n方法名：' .. method
        print(alert .. '\n字段偏移：0x' .. string.format("%X", v.address - add) .. ' (' .. v.address - add .. ')')
        print('——————')

        table.sort(Fields, function(a, b) return compareTables(a, b) end)
        local save = {}
        for i, v in pairs(Fields) do
            print(v.Fields .. '  0x' .. string.format("%X", v.offset))
            table.insert(save, {address = add + v.offset, flags = 4, name = v.Fields..' 0x' .. string.format("%X", v.offset)})
        end
        table.insert(save, {address = add, flags = 32, name = '['..k..']'..alert})
        table.insert(save, {address = Function, flags = 4, name = alert})
        gg.addListItems(save)
    else
        print('未找到字段')
    end
end
print('——————')
print('耗时：'..os.clock() - time)