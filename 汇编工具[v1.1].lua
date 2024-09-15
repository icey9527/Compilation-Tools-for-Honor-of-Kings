--[[
9.13 v1.0 
修复修改操作码界面style问题 
优化获取寄存器逻辑
新增提前返回选项

9.15 v1.1
修复勾选获取寄存器输入框报错
调整映射地址处原代码顺序
]]

function Set(address,flags,value) 
gg.setValues({{address = address,flags = flags,value = value}}) 
end
function BaVal(add, type) return gg.getValues({[1] = {address = add, flags = type}})[1]['value'] end
function toHex(number) return string.format("%X", number) end

function bit(address,register,ret)
if not register then register = 'X0' else register = tostring(register) end
local Tab = {}
for i = 0, 3 do
table.insert(Tab, {address = address + i * 4, flags = 4}) 
end
local Tab = gg.getValues(Tab)
local choice = Get_ARM(Tab)
local make = gg.allocatePage(gg.PROT_READ | gg.PROT_WRITE | gg.PROT_EXEC, 0)
local save = {}
local add_make = {'~A8 LDR X16, [PC,#0x8]','~A8 BR X16',make}
local set_make = {'~A8 STR '..register..', [X16,#0x64]!','~A8 LDR X12, [PC,#0x8]','~A8 BR X12',address + 0x10}
local flag = 4
for i, v in pairs(add_make) do
if i == #add_make then flag = 32 end
table.insert(save, {address = address + i * 4 - 4, value = v, flags = flag, name =  '[原地址#'..i..']'})
end
if ret == true then
for i = 1, 3 do table.remove(set_make, #set_make) end
table.insert(set_make, '~A8 RET')
else
for i, v in pairs(choice[2]) do
table.insert(set_make,1 + i, '~A8 '..v)
end
end
local flag = 4
for i, v in pairs(set_make) do
if i == #set_make and ret ~= true  then flag = 32 end
table.insert(save, {address = make + i * 4 - 4, value = v, flags = flag, name =  '[映射地址#'..i..']'})
end
gg.addListItems({{address = make + 0x64, flags = 4, name = '['..register..']寄存器写出'}})
register = nil
return save
end

function load_lib()
local sr = gg.prompt({'输入libil2cpp模块偏移\n支持使用逗号或分号隔开加载多个'},{''},{'text'}) if sr == nil or sr[1] == "" then return end
local cut = {}
local i = 0
for v in string.gmatch(sr[1], "[^,;]+") do
i = i + 1
table.insert(cut, { address = libil2cpp + v, flags = 4, name = '>>'..v})
end
gg.addListItems(cut)
end

function call()
sr = gg.getSelectedListItems()
if sr[1] == nil then
sr = gg.prompt({'输入地址','输入寄存器名称','提前返回'},{'','X0',false},{'text','text','checkbox'}) if sr == nil or sr[1]=='' then return end
if not string.sub(sr[1], 1, 2):lower():find('0x') then sr[1] = '0x'..sr[1] end
local set_Tab = bit(sr[1],sr[2],sr[3])
gg.setValues(set_Tab)
gg.addListItems(set_Tab)
else
local sr_ = gg.prompt({'共加载'..#sr..'个地址\n输入寄存器名称','提前返回'},{'X0',false},{'text','checkbox'}) if sr_ == nil or sr_[1]=='' then return end
for i = 1, #sr do
local set_Tab = bit(sr[i]['address'],sr_[1],sr_[2])
gg.setValues(set_Tab)
gg.addListItems(set_Tab)
end
end
sr = nil
end

function insert(choice)
table.insert(choice[1],1,'共载入'..#choice[2]..'个操作码\n勾选此项修改时导出文件')
table.insert(choice[2],1,false)
table.insert(choice[3],1,'checkbox')
end

function remove(choice)
for i = 1, 3 do
table.remove(choice[i],1)
end
end

function creat(Tab)
local save = gg.prompt({"输入保存文件名称"}, {os.date("%Y%m%d%H%M%S")}, {"text"})
local creat_Tab = {}
for i, v in pairs(Tab) do
table.insert(creat_Tab, {['offset'] = '0x'..toHex(v.address - libil2cpp), ['value'] = string.sub(v.value,5,-1)})
end
io.open(save[1] .. '.lua', "w+"):write(tostring(creat_Tab)):close()
gg.alert('生成完毕 >> 已保存至 '..save[1]..'.lua')
end

function set_creat()
local dqlj=gg.getFile()
local dir = string.match(dqlj, "(.-)[^\\/]*$")
local set=gg.prompt({'载入文件:'},{dir},{'file'})
   if set and set[1]:match(".+%.lua$") then
   local file=io.open(set[1],"r"):read("*a")
   local file_load = load('return '..file)
   if not file or not file_load then gg.alert('载入失败') return end
   local file = load('return '..file)()
   local set_ = {}
   for i, v in pairs(file) do
   if not v.offset or not v.value then return end
   table.insert(set_, {address = libil2cpp + v.offset, value = '~A8 '..v.value, flags = 4})
   end
   gg.setValues(set_)
   gg.alert('成功修改'..#set_..'个值')
end
end

function disasm()
local sr = gg.getSelectedListItems()
if sr[1] == nil then gg.alert('未勾选项目') return end
local choice = Get_ARM(sr)
return choice
end

function give_creat()
local set,choice = {},disasm()
if not choice then return end
for i, v in pairs(choice[2]) do
table.insert(set, {address = choice[1][i], value = '~A8 '..v, flags = 4})
end
creat(set)
end

function copy(Tab)
if Tab[1] == false then table.remove(Tab,1) end
local copyer = table.concat(Tab, '\n')
gg.copyText(copyer)
gg.alert('已复制以下操作码：\n\n'..copyer)
end

function Tools(Tab,style)
local mua = gg.alert('你的意思是？', '复制全部操作码', '切换编辑样式', '返回主页')
local mua_Tab = {function() copy(Tab) end,function() zt = style + 1 switch(style) end,function() zt = 1 return end}
if mua > 0 then mua_Tab[mua]() end
end

function switch(style)
if not style then local style_ = io.open('/sdcard/Android/style','r') if style_ then style = tonumber(style_:read("*a")) if style ~= 1 and style ~= 2 then style = 1 end else style = 1 end
else io.open('/sdcard/Android/style','w'):write(style) end
local style_Tab = {main,main_2}
style_Tab[style]()
end

function Get_ARM(addresses)
local arm_Text,arm_Tab,arm_Type,best = {},{},{},0
for i, v in pairs(addresses) do
local ARM = string.match(gg.disasm(gg.ASM_ARM64, v.address,v.value), "([^;]*)")
if string.sub(ARM, 3, 3) ~= '' then
best = best + 1
table.insert(arm_Text, '0x'..toHex(v.address))
table.insert(arm_Tab, ARM) 
table.insert(arm_Type, 'text')
end
end
return {arm_Text,arm_Tab,arm_Type}
end

function main()
zt = 2
local choice = disasm()
if not choice or #choice[2] < 1 then print('未找到操作码') return end
local mare = gg.choice(choice[2], nil, '共载入'..#choice[2]..'个操作码')
if not mare then Tools(choice[2],2) else 
local edit = gg.prompt({choice[1][mare]},{choice[2][mare]},{choice[3][mare]})
if edit then 
if tonumber(edit[1]) == 0 or edit[1] == '' then edit[1] = 'NOP' end
Set(choice[1][mare],4,'~A8 '..edit[1])
end
end
end

function main_2()
zt = 3
local choice = disasm()
if not choice or #choice[2] < 1 then print('未找到操作码') return end
insert(choice)
local mare = gg.prompt(choice[1],choice[2],choice[3])
if not mare then Tools(choice[2],1) else 
if mare then
local set = {}
local creat_ = mare[1]
remove(choice) table.remove(mare,1)
for i, v in pairs(mare) do
if tonumber(v) == 0 or v == '' then mare[i] = 'NOP' end
end
for i, v in pairs(mare) do
if v ~= choice[2][i] then table.insert(set, {address = choice[1][i], value = '~A8 '..v, flags = 4}) end 
end
if #set > 0 then
if creat_ == true then creat(set) end
gg.setValues(set) 
else
gg.alert('你啥都没改啊\n哥们儿？')
end
end
end
end

function home()
zt = 1
local mumi_set = {load_lib,call,switch,give_creat,set_creat,function() os.exit() end}
    local mumi = gg.multiChoice({'加载模块偏移','获取寄存器值','修改操作码','生成文件','载入文件','退出脚本'},nil,'模块：libil2cpp.so\n端口：'..Port..'\nPowered by 9527')
if mumi then
for i, v in pairs(mumi) do
if v == true then mumi_set[i]() end
end
end
end



local il2cpp=gg.getRangesList("libil2cpp.so")
for y=1, 11 do 
local db=il2cpp[y]['start'] 
if BaVal(db+0x38565f4,4) == '-1447199747' then Port = y break end
end
if not Port then gg.alert('模块加载失败') else libil2cpp = il2cpp[Port]['start'] end
gg.showUiButton() zt = 1
while true do
if gg.isClickedUiButton() then
local list_ui = {home,main,main_2}
list_ui[zt]()
end
end