function BaVal(add, type) return gg.getValues({[1] = {address = add, flags = type}})[1]['value'] end
function readUtf8String(memoryAddress) local result = "" local offset = 0 while true do local byteValue = gg.getValues({ { address = memoryAddress + offset, flags = 1 } })[1].value if byteValue == 0 then break end result = result .. utf8.char(byteValue) offset = offset + 1 end return result end
function compareTables(t1, t2) return t1.offset < t2.offset end

local type_Tab = {
['UInt64'] = 65535,
['void'] = 131071,
['private'] = 262143
}
gg.clearResults()
local memory = gg.getRanges()
gg.setRanges(gg.REGION_C_ALLOC)
local sr = gg.getSelectedListItems()
if not sr[1] then gg.alert('未勾选项目') return end
local range = gg.prompt({'反查范围(函数头0即可)[0;80]'}, {'0'}, {'number'})
if not range then return end
local result,range = {},range[1]
for i = 1,#sr do
local add = sr[i].address
gg.searchNumber((add - range)..'~'..add,32)
local all = gg.getResults(gg.getResultsCount())
gg.clearResults()
if #all == 0 then gg.alert('第'..i..'条未找到结果')
else
for _, v in ipairs(all) do
local method = BaVal(v.address + 24,32)
if method and method ~= 0 and gg.getValuesRange({{address = method}})[1] == 'O' then
local type = BaVal(v.address -8, 4)
local offset_ = BaVal(v.address + 144, 32)
for name, value in pairs(type_Tab) do
if type == value then type = name break end
end
table.insert(result, {
['class'] = readUtf8String(BaVal(BaVal(v.address + 32,32) + 16,32)),
['method'] = readUtf8String(method),
['type'] = type,
['offset'] = add - v.value,
['serial'] = i
})
end end end end
gg.setRanges(memory)
table.sort(result, function(a, b) return compareTables(a, b) end)
local alert = '反查结果\n\n'
for i, v in pairs(result) do alert = alert..'#'..i..'\n类名：'..v.class..'\n方法名：'..v.method..'\n偏移：0x'..string.format("%X", v.offset)..'('..v.offset..')\n类型：'..v.type..'\n保存列表：['..v.serial..']\n\n' end
print(alert)